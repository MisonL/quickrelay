package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func (ackAudit) RecordCommandStart(string, json.RawMessage) error { return nil }
func (ackAudit) RecordCommandResult(string, json.RawMessage)      {}
func (ackAudit) RecordCommandUnknown(string, uint64)              {}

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
	for _, want := range []string{`"stdout":"a`, `"done":true`, `/tmp`, `"exit":0`} {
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

type wsNetConn struct {
	fc  proto.FrameConn
	ctx context.Context
	buf []byte
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	for {
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			return n, nil
		}
		f, err := c.fc.ReadFrame(c.ctx)
		if err != nil {
			return 0, err
		}
		if f.Type == proto.FrameClose {
			return 0, errors.New("relay closed")
		}
		if len(f.Binary) > 0 {
			c.buf = f.Binary
		}
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	if err := c.fc.WriteFrame(c.ctx, proto.Frame{Binary: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsNetConn) Close() error                     { return nil }
func (c *wsNetConn) LocalAddr() net.Addr              { return hostAddr{} }
func (c *wsNetConn) RemoteAddr() net.Addr             { return hostAddr{} }
func (c *wsNetConn) SetDeadline(time.Time) error      { return nil }
func (c *wsNetConn) SetReadDeadline(time.Time) error  { return nil }
func (c *wsNetConn) SetWriteDeadline(time.Time) error { return nil }

type hostAddr struct{}

func (hostAddr) Network() string { return "websocket" }
func (hostAddr) String() string  { return "test-host" }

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
	hello, _ := json.Marshal(map[string]string{
		"hostname": "decoy", "os": "windows", "arch": "amd64", "version": "test", "host_pubkey": decoyPubkey,
	})
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		t.Fatalf("raw hello: %v", err)
	}
	f, err := fc.ReadFrame(ctx)
	if err != nil || f.Type != proto.FrameRegistered {
		t.Fatalf("raw registered = %+v, err %v", f, err)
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
		stream := &wsNetConn{fc: fc, ctx: ctx}
		// The real host serves SSH only after the relay forwards the agent
		// key; the first server banner must therefore come after the agent is
		// attached, or the relay has nobody to forward it to.
		for {
			f, err := fc.ReadFrame(ctx)
			if err != nil {
				return
			}
			if f.Type == proto.FrameAgentPubkey {
				break
			}
			if f.Type == proto.FrameData {
				stream.buf = append(stream.buf, f.Binary...)
			}
		}
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, nil
		}}
		cfg.AddHostKey(servedKey)
		conn, chans, reqs, err := ssh.NewServerConn(stream, cfg)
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
