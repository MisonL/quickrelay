package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

type ackAudit struct{}

func (ackAudit) RecordCommandStart(string, json.RawMessage) error  { return nil }
func (ackAudit) RecordCommandResult(string, json.RawMessage) error { return nil }
func (ackAudit) RecordCommandUnknown(string, uint64) error         { return nil }
func (ackAudit) RecordFileStart(string, json.RawMessage) error     { return nil }
func (ackAudit) RecordFileResult(string, json.RawMessage) error    { return nil }
func (ackAudit) RecordFileUnknown(string, uint64) error            { return nil }

type chain struct {
	store  *relay.Store
	server *httptest.Server
	link   string
	token  string
}

func startChain(t *testing.T) *chain {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		RegisterBurst: 100,
		MaxPending:    100,
	})
	mux := relay.NewHandler(st, ackAudit{})
	srv := httptest.NewServer(mux)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		srv.Close()
		st.Stop()
	})

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()
	return &chain{store: st, server: srv, link: srv.URL + "/#token=" + token, token: token}
}

func connectChain(t *testing.T, rig *chain) *Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := Connect(ctx, rig.link)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(sess.Close)
	return sess
}

func TestREPLJSONExecAndStatePersistence(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions; Windows covered on a real machine")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)

	in := strings.NewReader(`{"op":"exec","id":1,"cmd":"echo a"}
{"op":"exec","id":2,"cmd":"cd /tmp"}
{"op":"exec","id":3,"cmd":"pwd"}
{"op":"quit"}
`)
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := out.String()
	for _, want := range []string{`"stdout_tail":"a`, `"done":true`, `/tmp`, `"exit":0`} {
		if !strings.Contains(got, want) {
			t.Fatalf("REPL output missing %q:\n%s", want, got)
		}
	}
}

func TestREPLMultilineCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)

	req, _ := json.Marshal(Request{Op: "exec", ID: 1, Cmd: "echo one\necho two\necho three"})
	in := bytes.NewReader(append(append(req, '\n'), []byte(`{"op":"quit"}`+"\n")...))
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := out.String()
	for _, want := range []string{"one", "two", "three"} {
		if !strings.Contains(got, want) {
			t.Fatalf("multiline output missing %q:\n%s", want, got)
		}
	}
}

func TestREPLSugarExec(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	var out bytes.Buffer
	if err := sess.Run(strings.NewReader("exec echo sugar\nquit\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(out.String(), "sugar") {
		t.Fatalf("sugar exec output:\n%s", out.String())
	}
}

func TestREPLPushPull(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)

	dir := t.TempDir()
	local := filepath.Join(dir, "local.txt")
	content := "中文内容\nline two\n"
	if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
		t.Fatalf("write local: %v", err)
	}
	remote := filepath.Join(dir, "remote", "uploaded.txt")
	pulled := filepath.Join(dir, "pulled.txt")
	pushReq, _ := json.Marshal(Request{Op: "push", ID: 1, Local: local, Remote: remote})
	pullReq, _ := json.Marshal(Request{Op: "pull", ID: 2, Local: pulled, Remote: remote})
	in := bytes.NewReader([]byte(string(pushReq) + "\n" + string(pullReq) + "\n" + `{"op":"quit"}` + "\n"))
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, err := os.ReadFile(remote)
	if err != nil || string(got) != content {
		t.Fatalf("remote content = %q, err %v (output %q)", got, err, out.String())
	}
	back, err := os.ReadFile(pulled)
	if err != nil || string(back) != content {
		t.Fatalf("pulled content = %q, err %v", back, err)
	}
}

func TestConnectInvalidLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Connect(ctx, "https://relay.example.test/not-a-link"); !errors.Is(err, ErrInvalidRemoteLink) {
		t.Fatalf("Connect(no token) = %v, want ErrInvalidRemoteLink", err)
	}
	// Historical token-in-path links are no longer accepted.
	if _, err := Connect(ctx, "https://relay.example.test/r/legacy-token"); !errors.Is(err, ErrInvalidRemoteLink) {
		t.Fatalf("Connect(/r/ token) = %v, want ErrInvalidRemoteLink", err)
	}
	// A malformed link must not echo the token back to the operator.
	const secret = "SYNTHETICTOKENVALUE"
	_, err := Connect(ctx, "https://relay.example.test/%zz#token="+secret)
	if !errors.Is(err, ErrInvalidRemoteLink) {
		t.Fatalf("Connect(malformed) = %v, want ErrInvalidRemoteLink", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("malformed link error echoed the token: %v", err)
	}

	rig := startChain(t)
	if _, err := Connect(ctx, rig.server.URL+"/#token=unknown-token"); !errors.Is(err, ErrTokenRejected) {
		t.Fatalf("Connect(unknown token) = %v, want ErrTokenRejected", err)
	}
}

// rawHost starts a WebSocket host peer that registers a decoy host key but
// serves SSH with a different key, to exercise the P0 host-key pinning.
func rawHostKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestHostKeyMismatchAbortsBeforeCommands(t *testing.T) {
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute, RegisterBurst: 100})
	mux := relay.NewHandler(st, ackAudit{})
	srv := httptest.NewServer(mux)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); srv.Close(); st.Stop() })

	// The decoy key the relay will forward to the agent.
	_, decoyPubkey := rawHostKey(t)
	// The different key the raw host actually serves SSH with.
	servedKey, _ := rawHostKey(t)

	dialCtx, cancelDial := context.WithTimeout(ctx, 3*time.Second)
	defer cancelDial()
	ws, _, err := websocket.Dial(dialCtx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/host", nil)
	if err != nil {
		t.Fatalf("raw host dial: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	fc := proto.NewFrameConn(ws)
	dispatch := proto.NewDispatch(fc)
	hello, _ := json.Marshal(map[string]string{
		"hostname": "decoy", "os": "windows", "arch": "amd64", "version": "test", "host_pubkey": decoyPubkey,
	})
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		t.Fatalf("raw hello: %v", err)
	}
	f, err := dispatch.ReadControl(ctx)
	if err != nil || f.Type != proto.FrameRegistered {
		t.Fatalf("raw registered frame type = %q, err %v", f.Type, err)
	}
	var reg struct {
		Code      string `json:"code"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	token, err := st.Approve(reg.SessionID, reg.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	var shellStarted atomic.Bool
	go func() {
		// The real host serves SSH only after the relay forwards the agent
		// key; the first server banner must therefore come after the agent is
		// attached, or the relay has nobody to forward it to.
		for {
			f, err := dispatch.ReadControl(ctx)
			if err != nil {
				return
			}
			if f.Type == proto.FrameAgentPubkey {
				break
			}
		}
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, nil
		}}
		cfg.AddHostKey(servedKey)
		conn, chans, reqs, err := ssh.NewServerConn(dispatch.Stream(), cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			shellStarted.Store(true)
			_ = newCh.Reject(ssh.UnknownChannelType, "unexpected")
		}
	}()

	link := srv.URL + "/#token=" + token
	_, err = Connect(ctx, link)
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("Connect against a mismatched host key = %v, want ErrHostKeyMismatch", err)
	}
	if shellStarted.Load() {
		t.Fatal("a shell channel was opened despite the host-key mismatch")
	}
}

func TestREPLRejectsDuplicateIDs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)
	marker := filepath.Join(t.TempDir(), "runs")

	in := strings.NewReader(`{"op":"exec","id":9,"cmd":"echo run >> ` + marker + `"}
{"op":"exec","id":9,"cmd":"echo run >> ` + marker + `"}
{"op":"quit"}
`)
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(out.String(), "请求 ID 已使用") {
		t.Fatalf("duplicate id was not rejected:\n%s", out.String())
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if lines := strings.Count(string(data), "run"); lines != 1 {
		t.Fatalf("duplicate id executed %d times, want 1", lines)
	}
}

func TestREPLTransportErrorIsReported(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	sess.streams.Close()

	var out bytes.Buffer
	err := sess.Run(strings.NewReader(`{"op":"exec","id":1,"cmd":"echo lost"}`+"\n"), &out)
	if err == nil {
		t.Fatal("Run returned nil after the transport was closed")
	}
	if !strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), `"error"`) {
		t.Fatalf("transport failure produced no associated error response:\n%s", out.String())
	}
}

func TestREPLPushFailureDoesNotBlockLaterExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)
	dir := t.TempDir()
	local := filepath.Join(dir, "local.txt")
	if err := os.WriteFile(local, []byte("content"), 0o644); err != nil {
		t.Fatalf("write local: %v", err)
	}
	remote := filepath.Join(dir, "target.txt")
	first, _ := json.Marshal(Request{Op: "push", ID: 1, Local: local, Remote: remote})
	// The second push omits force and collides with the existing file.
	second, _ := json.Marshal(Request{Op: "push", ID: 2, Local: local, Remote: remote})
	in := bytes.NewReader([]byte(string(first) + "\n" + string(second) + "\n" + `{"op":"exec","id":3,"cmd":"echo still-alive"}` + "\n" + `{"op":"quit"}` + "\n"))
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, `"id":2`) || !strings.Contains(got, `"error"`) {
		t.Fatalf("push failure missing {id,error}:\n%s", got)
	}
	if !strings.Contains(got, "still-alive") {
		t.Fatalf("exec after push failure did not run:\n%s", got)
	}
}

func TestREPLTransportErrorSurvivesQuit(t *testing.T) {
	for _, quit := range []string{`{"op":"quit"}`, "quit", "exit"} {
		rig := startChain(t)
		sess := connectChain(t, rig)
		sess.streams.Close()
		in := strings.NewReader(`{"op":"exec","id":1,"cmd":"echo lost"}` + "\n" + quit + "\n")
		var out bytes.Buffer
		if err := sess.Run(in, &out); err == nil {
			t.Fatalf("quit %q returned nil after a transport failure", quit)
		}
	}
}

func TestREPLNormalQuitReturnsNil(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	var out bytes.Buffer
	if err := sess.Run(strings.NewReader("exec echo ok\nquit\n"), &out); err != nil {
		t.Fatalf("normal quit returned %v", err)
	}
}

// TestREPLRejectsOverLongCommand covers P2-1: a command over the local cap is
// refused with a Chinese hint and the session stays usable for the next
// command, instead of sending an oversized audit frame that tears it down.
// Removing the local check lets the request reach the host, where the shell
// rejects it ("command too long") and the dispatch guard refuses the oversized
// audit frame; the session survives but the local Chinese hint is missing, so
// this test fails on the hint assertion.
func TestREPLRejectsOverLongCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)

	huge, _ := json.Marshal(Request{Op: "exec", ID: 1, Cmd: strings.Repeat("a", proto.MaxCommandBytes+1)})
	in := bytes.NewReader([]byte(string(huge) + "\n" + `{"op":"exec","id":2,"cmd":"echo still-alive"}` + "\n" + `{"op":"quit"}` + "\n"))
	var out bytes.Buffer
	if err := sess.Run(in, &out); err != nil {
		t.Fatalf("over-long command killed the session: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "命令过长") || !strings.Contains(got, `"id":1`) {
		t.Fatalf("over-long command did not get a Chinese refusal:\n%s", got)
	}
	if !strings.Contains(got, "still-alive") {
		t.Fatalf("session was not usable after the refusal:\n%s", got)
	}
}

// TestExecRejectsOverLongCommandAtAPI pins the programmatic path too: Exec
// refuses the command before it reaches the wire.
func TestExecRejectsOverLongCommandAtAPI(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	var out bytes.Buffer
	_, err := sess.Exec(strings.Repeat("a", proto.MaxCommandBytes+1), false, &out)
	if !errors.Is(err, ErrCommandTooLong) {
		t.Fatalf("Exec(over-long) = %v, want ErrCommandTooLong", err)
	}
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }

// TestExecRejectsOverlongResponseLine bounds the agent side of the output
// path: a host response line larger than the cap must not be buffered without
// limit; the line is drained, exec reports the over-long response, and the
// stream stays in sync for the next response.
func TestExecRejectsOverlongResponseLine(t *testing.T) {
	pr, pw := io.Pipe()
	sess := &Session{
		shell:  &ssh.Session{},
		in:     nopWriteCloser{},
		reader: bufio.NewReader(pr),
	}
	go func() {
		_, _ = io.WriteString(pw, strings.Repeat("x", 2<<20)+"\n"+`{"id":2,"done":true,"exit":7}`+"\n")
		_ = pw.Close()
	}()
	var out bytes.Buffer
	if _, err := sess.execWithID(1, "echo hi", false, &out); err == nil {
		t.Fatal("execWithID accepted a 2 MiB response line without a cap")
	} else if !strings.Contains(err.Error(), "响应行超过上限") {
		t.Fatalf("execWithID error = %v, want the over-long response message", err)
	}
	exit, err := sess.execWithID(2, "echo hi", false, &out)
	if err != nil || exit != 7 {
		t.Fatalf("response after the drained line = (%d, %v), want (7, nil)", exit, err)
	}
}

// TestReadLineBoundedCapBoundary pins the exact 1 MiB boundary of the
// response-line cap: a line of exactly maxShellResponseBytes (newline
// included) is accepted, one byte more is drained to its newline and refused
// with errShellResponseTooLong, and the stream stays in sync for the next
// line.
func TestReadLineBoundedCapBoundary(t *testing.T) {
	atCap := strings.Repeat("a", maxShellResponseBytes-1) + "\n"
	overCap := strings.Repeat("b", maxShellResponseBytes) + "\n"
	r := bufio.NewReader(strings.NewReader(atCap + overCap + "ok\n"))

	line, err := readLineBounded(r, maxShellResponseBytes)
	if err != nil || len(line) != maxShellResponseBytes {
		t.Fatalf("line at the cap = (len %d, %v), want (len %d, nil)", len(line), err, maxShellResponseBytes)
	}
	line, err = readLineBounded(r, maxShellResponseBytes)
	if !errors.Is(err, errShellResponseTooLong) || line != nil {
		t.Fatalf("line one byte over the cap = (%d bytes, %v), want (nil, errShellResponseTooLong)", len(line), err)
	}
	line, err = readLineBounded(r, maxShellResponseBytes)
	if err != nil || string(line) != "ok\n" {
		t.Fatalf("line after the drained over-long line = (%q, %v), want (\"ok\\n\", nil)", string(line), err)
	}
}

// TestSessionEndsWhenRelayClosesIdleREPL covers P2-8: with stdin blocked
// (an idle REPL), a relay FrameClose must end Run with the relay's reason
// instead of waiting for stdin or exiting clean on EOF.
func TestSessionEndsWhenRelayClosesIdleREPL(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)

	// Idle stdin: never yields a line and never reaches EOF, like a terminal.
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close(); _ = pr.Close() })

	runErr := make(chan error, 1)
	var out bytes.Buffer
	go func() { runErr <- sess.Run(pr, &out) }()

	time.Sleep(100 * time.Millisecond)
	if err := rig.store.Close(hostSessionID(t, rig), "relay-shutdown"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-runErr:
		var closed *SessionClosedError
		if !errors.As(err, &closed) {
			t.Fatalf("Run after relay close = %v, want SessionClosedError", err)
		}
		if closed.Reason != "relay-shutdown" {
			t.Fatalf("close reason = %q, want relay-shutdown", closed.Reason)
		}
		if !strings.Contains(err.Error(), "重新获取链接") {
			t.Fatalf("relay close error lacks a next-step hint: %q", err.Error())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an idle REPL did not notice the relay closed the session")
	}
}

// hostSessionID finds the one session in the store (the chain has exactly one).
func hostSessionID(t *testing.T, rig *chain) string {
	t.Helper()
	all := rig.store.All()
	if len(all) == 0 {
		t.Fatal("no session in store")
	}
	return all[0].ID
}

// TestIdleEOFAfterSessionEndIsNotCleanExit covers P2-8's EOF case: if the
// session already ended, a stdin EOF must report the end rather than exit 0.
func TestIdleEOFAfterSessionEndIsNotCleanExit(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	// Let the control consumer observe the transport end.
	sess.streams.Close()
	select {
	case <-sess.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("session did not observe the transport end")
	}

	var out bytes.Buffer
	err := sess.Run(strings.NewReader(""), &out)
	if err == nil {
		t.Fatal("EOF on an already-ended session returned nil (would exit 0)")
	}
}

// pingFC is a FrameConn test double whose inbound channel feeds the Dispatch's
// read loop, so a test can push relay-to-agent ping frames after Connect.
type pingFC struct {
	in     chan proto.Frame
	closed chan struct{}
	once   sync.Once
}

func newPingFC() *pingFC {
	return &pingFC{in: make(chan proto.Frame, 256), closed: make(chan struct{})}
}

func (f *pingFC) ReadFrame(ctx context.Context) (proto.Frame, error) {
	select {
	case fr := <-f.in:
		return fr, nil
	case <-f.closed:
		return proto.Frame{}, io.EOF
	case <-ctx.Done():
		return proto.Frame{}, ctx.Err()
	}
}

func (f *pingFC) WriteFrame(ctx context.Context, fr proto.Frame) error { return nil }
func (f *pingFC) Close(string) error                                   { f.once.Do(func() { close(f.closed) }); return nil }

// TestSessionDrainsPingsWithoutOverflow covers P2-9: the relay heartbeat
// pings must be consumed so a long session cannot overflow the bounded control
// queue. Two control-queue capacities' worth of pings are pushed inbound; all
// must be drained without a control-overflow.
//
// This test starts the consumer directly to isolate queue draining; the
// Connect wiring that starts it (go s.consumeControl()) is covered by
// TestSessionEndsWhenRelayClosesIdleREPL, which fails if that line is removed.
func TestSessionDrainsPingsWithoutOverflow(t *testing.T) {
	fc := newPingFC()
	d := proto.NewDispatch(fc)
	s := &Session{streams: d, ended: make(chan struct{})}
	go s.consumeControl()
	t.Cleanup(func() { _ = d.Close() })

	// The relay pings once per heartbeat; a long session sends far more pings
	// than the queue holds over its lifetime. Deliver them at a pace the
	// consumer keeps up with (a burst all at once would legitimately overflow
	// the non-blocking queue, which the overflow test covers separately).
	for i := 0; i < proto.DefaultControlQueue*2; i++ {
		fc.in <- proto.Frame{Type: proto.FramePing}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if err := d.Err(); err != nil {
		t.Fatalf("pings overflowed the control queue: %v", err)
	}
	select {
	case <-s.ended:
		t.Fatal("session ended because pings overflowed")
	default:
	}
}

// TestInterruptStopsCommandAndKeepsSession covers P2-2: Interrupt (what Ctrl-C
// triggers) aborts the in-flight command, reports it as interrupted, and the
// next command runs on a fresh channel.
func TestInterruptStopsCommandAndKeepsSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)

	// Run "sleep 30" and interrupt it after it starts.
	pr, pw := io.Pipe()
	var out bytes.Buffer
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, &out) }()

	go func() { _, _ = io.WriteString(pw, "exec sleep 30\n") }()
	time.Sleep(300 * time.Millisecond)
	sess.Interrupt()
	// Give the interrupted command a moment to report, then run another.
	time.Sleep(300 * time.Millisecond)
	go func() { _, _ = io.WriteString(pw, "exec echo after-interrupt\n") }()
	time.Sleep(300 * time.Millisecond)
	_, _ = io.WriteString(pw, "quit\n")
	_ = pw.Close()

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run after interrupt = %v, want nil (clean quit)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not finish after quit")
	}
	got := out.String()
	if !strings.Contains(got, "当前命令已中断") {
		t.Fatalf("interrupt was not reported:\n%s", got)
	}
	if !strings.Contains(got, "after-interrupt") {
		t.Fatalf("session was not usable after interrupt:\n%s", got)
	}
}

// TestTerminateEndsSessionNormally covers P2-2's SIGTERM path: Terminate
// interrupts a running command and Run reports ErrTerminated (main maps it to
// exit 0 after the bye).
func TestTerminateEndsSessionNormally(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := startChain(t)
	sess := connectChain(t, rig)

	pr, pw := io.Pipe()
	var out bytes.Buffer
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, &out) }()
	go func() { _, _ = io.WriteString(pw, "exec sleep 30\n") }()
	time.Sleep(300 * time.Millisecond)
	sess.Terminate()

	select {
	case err := <-runErr:
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("Run after Terminate = %v, want ErrTerminated", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Terminate did not end the session loop")
	}
	_ = pw.Close()
}

// TestSessionClosedErrorNotices pins the Chinese close notices for the relay
// reasons an operator can act on, including control-send-overflow.
func TestSessionClosedErrorNotices(t *testing.T) {
	cases := map[string]string{
		"control-overflow":      "控制消息积压，服务端已结束本次会话。",
		"control-send-overflow": "控制消息积压，服务端已结束本次会话。",
		"host-lost":             "用户端已断开，会话结束。",
		"relay-shutdown":        "服务端关闭了本会话（重启或升级），请回控制台重新获取链接。",
	}
	for reason, want := range cases {
		if got := (&SessionClosedError{Reason: reason}).Error(); got != want {
			t.Fatalf("SessionClosedError(%s) = %q, want %q", reason, got, want)
		}
	}
	if got := (&SessionClosedError{Reason: "some-unknown"}).Error(); got != "agent: 会话已结束：some-unknown" {
		t.Fatalf("unknown reason = %q", got)
	}
}

// TestParseRemoteLinkFragment covers the strict fragment requirement: only a
// `token=<value>` fragment is accepted; arbitrary fragments such as `#foo`,
// an empty fragment or `#token=` are invalid links.
func TestParseRemoteLinkFragment(t *testing.T) {
	endpoint, token, err := ParseRemoteLink("https://relay.example.test/#token=synthetic")
	if err != nil || token != "synthetic" || endpoint != "wss://relay.example.test/ws/agent" {
		t.Fatalf("ParseRemoteLink(valid) = (%q, %q, %v)", endpoint, token, err)
	}
	invalid := []string{
		"https://relay.example.test/#foo",
		"https://relay.example.test/#",
		"https://relay.example.test/#token=",
		"https://relay.example.test/#token=a&b=c",
		"https://relay.example.test/",
		"https://relay.example.test/#Token=abc",
	}
	for _, raw := range invalid {
		if _, _, err := ParseRemoteLink(raw); !errors.Is(err, ErrInvalidRemoteLink) {
			t.Fatalf("ParseRemoteLink(%q) err = %v, want ErrInvalidRemoteLink", raw, err)
		}
	}
}
