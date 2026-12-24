package host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

type testAuditSink struct {
	mu             sync.Mutex
	fail           bool
	failFileStart  bool
	failFileResult bool
	// resultHold delays the relay ack for command results: the record is
	// written first, then the handler blocks until the channel closes.
	resultHold   chan struct{}
	starts       []json.RawMessage
	results      []json.RawMessage
	unknowns     []uint64
	fileStarts   []auditFrame
	fileResults  []auditFrame
	fileUnknowns []uint64
	// fileResultRaw keeps the wire payloads so a test can assert on the JSON
	// field names instead of only on this package's own struct tags.
	fileResultRaw []json.RawMessage
	fileStartRaw  []json.RawMessage
}

func (s *testAuditSink) RecordCommandStart(_ string, payload json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return io.ErrClosedPipe
	}
	s.starts = append(s.starts, append(json.RawMessage(nil), payload...))
	return nil
}

func (s *testAuditSink) RecordCommandResult(_ string, payload json.RawMessage) error {
	s.mu.Lock()
	if s.fail {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	s.results = append(s.results, append(json.RawMessage(nil), payload...))
	hold := s.resultHold
	s.mu.Unlock()
	if hold != nil {
		// The record is durable but the ack has not gone out yet, so the host
		// still has the result in flight.
		<-hold
	}
	return nil
}

// holdResults delays command result acks until the returned release function
// runs, so a test can act while a result is in flight.
func (s *testAuditSink) holdResults() (release func()) {
	hold := make(chan struct{})
	s.mu.Lock()
	s.resultHold = hold
	s.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(hold) }) }
}

func (s *testAuditSink) RecordCommandUnknown(_ string, id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unknowns = append(s.unknowns, id)
	return nil
}

func (s *testAuditSink) setFail(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = fail
}

func (s *testAuditSink) setFileFailures(start, result bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failFileStart = start
	s.failFileResult = result
}

func (s *testAuditSink) RecordFileStart(_ string, payload json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail || s.failFileStart {
		return io.ErrClosedPipe
	}
	var f auditFrame
	if err := json.Unmarshal(payload, &f); err != nil {
		return err
	}
	s.fileStarts = append(s.fileStarts, f)
	s.fileStartRaw = append(s.fileStartRaw, append(json.RawMessage(nil), payload...))
	return nil
}

func (s *testAuditSink) RecordFileResult(_ string, payload json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail || s.failFileResult {
		return io.ErrClosedPipe
	}
	var f auditFrame
	if err := json.Unmarshal(payload, &f); err != nil {
		return err
	}
	s.fileResults = append(s.fileResults, f)
	s.fileResultRaw = append(s.fileResultRaw, append(json.RawMessage(nil), payload...))
	return nil
}

func (s *testAuditSink) RecordFileUnknown(_ string, id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileUnknowns = append(s.fileUnknowns, id)
	return nil
}

func (s *testAuditSink) fileCounts() (starts, results, unknowns int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.fileStarts), len(s.fileResults), len(s.fileUnknowns)
}

func (s *testAuditSink) fileTransferRecords() (starts, results []auditFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]auditFrame(nil), s.fileStarts...), append([]auditFrame(nil), s.fileResults...)
}

// fileResultPayloads returns the raw file-result payloads as they arrived on
// the wire, so a test can assert on the JSON field names themselves.
func (s *testAuditSink) fileResultPayloads() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]json.RawMessage(nil), s.fileResultRaw...)
}

func (s *testAuditSink) unknownFileIDs() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint64(nil), s.fileUnknowns...)
}

func (s *testAuditSink) counts() (starts, results, unknowns int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.starts), len(s.results), len(s.unknowns)
}

// commandResults snapshots the command result payloads under the sink lock.
func (s *testAuditSink) commandResults() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]json.RawMessage(nil), s.results...)
}

type secureRig struct {
	store    *relay.Store
	server   *httptest.Server
	audit    *testAuditSink
	conn     *Conn
	signer   ssh.Signer
	agentD   *proto.Dispatch
	agentWS  *websocket.Conn
	ready    hostReady
	serveErr chan error
}

func newSecureRig(t *testing.T) *secureRig {
	t.Helper()
	return newSecureRigWith(t, time.Minute, Options{SFTP: SFTPSubsystem, AuditTimeout: 2 * time.Second})
}

func newSecureRigWith(t *testing.T, storeTTL time.Duration, opts Options) *secureRig {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:    storeTTL,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
		MaxPending:    100,
	})
	audit := &testAuditSink{}
	hand := relay.NewHandler(st, audit)
	srv := httptest.NewServer(hand)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		srv.Close()
		st.Stop()
	})

	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("host Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	sess, ok := st.Get(conn.SessionID())
	if !ok {
		t.Fatal("session missing after registration")
	}
	token, err := st.Approve(conn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	signer, pubkey := newAgentKey(t)
	ws, dispatch, ready := connectAgent(t, srv, token, pubkey)
	t.Cleanup(func() { _ = ws.Close(websocket.StatusNormalClosure, "") })

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- Serve(ctx, conn, opts)
	}()
	return &secureRig{
		store:    st,
		server:   srv,
		audit:    audit,
		conn:     conn,
		signer:   signer,
		agentD:   dispatch,
		agentWS:  ws,
		ready:    ready,
		serveErr: serveErr,
	}
}

func newAgentKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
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

// pinnedHostKey enforces the relay-forwarded host key in the test client.
func pinnedHostKey(t *testing.T, ready hostReady) ssh.HostKeyCallback {
	t.Helper()
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ready.HostPubkey))
	if err != nil {
		t.Fatalf("parse ready host key: %v", err)
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !equalPublicKeys(key, pinned) {
			return fmt.Errorf("host: host key does not match the relay-forwarded key")
		}
		return nil
	}
}

type shellClient struct {
	client *ssh.Client
	sess   *ssh.Session
	in     io.WriteCloser
	reader *bufio.Reader
	seq    uint64
	// replyBudget overrides shellReplyBudget for the reply reads of run,
	// collect and reply. Only the tests that pin the bound itself set it, so
	// those cases fail in seconds instead of making the whole suite pay the
	// 30s budget on the silence they simulate.
	replyBudget time.Duration
}

func dialSSHClient(t *testing.T, rig *secureRig) *ssh.Client {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(rig.signer)},
		HostKeyCallback: pinnedHostKey(t, rig.ready),
		Timeout:         5 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(rig.agentD.Stream(), "quickrelay", cfg)
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	t.Cleanup(func() { client.Close() })
	return client
}

func openShellOn(t *testing.T, client *ssh.Client) *shellClient {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	in, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("request shell: %v", err)
	}
	return &shellClient{client: client, sess: sess, in: in, reader: bufio.NewReader(stdout)}
}

func dialShell(t *testing.T, rig *secureRig) *shellClient {
	t.Helper()
	return openShellOn(t, dialSSHClient(t, rig))
}

type shellReply struct {
	stdout string
	stderr string
	exit   int
	// maxStdout is the largest stdout payload seen in any single response
	// frame while reading this reply. Tests that pin the pump's chunking
	// (TestPersistentShellHugeLineStaysBounded) assert on it; the read itself
	// is the same bounded readReplies loop every reply path uses.
	maxStdout int
}

// shellReplyBudget bounds how long any shellClient reply read waits for the
// final response of one command: run, collect, and reply all go through
// readReplies/the reply() loop below, each with this budget (overridable per
// client with replyBudget for the tests that pin the bound itself). Every
// command the callers send (echo, cd, exit, printf, even `seq 1 20000`)
// completes well under a second against a healthy host - CI ubuntu measures
// 0.07s for seq 1 5000 and 0.21s for the fresh seq 1 20000 - so 30s leaves a
// hundred-fold margin while still turning "the host stopped replying" into a
// single fast case failure that names the command and the budget, instead of
// blocking on the read until the go test global timeout kills the whole
// package run and loses every other case's result (the reliability line
// established in items 194/202, see CHANGELOG "开发与 CI 侧" and docs/build.md
// "本地验证与 CI"). Tests that assert on the bound directly keep their own
// explicit, much shorter budgets (runWithin, and replyBudget with the
// child-process pinning tests below).
const shellReplyBudget = 30 * time.Second

// budget is the reply-read deadline this client applies by default.
func (c *shellClient) budget() time.Duration {
	if c.replyBudget > 0 {
		return c.replyBudget
	}
	return shellReplyBudget
}

// noFinalResponse formats the budget-overrun failure for every read path: it
// names the command (when the caller has one) and the budget, so a hung host
// is diagnosable from the single failing case alone.
func noFinalResponse(command string, budget time.Duration) string {
	if command == "" {
		return fmt.Sprintf("no final response within %s: the host stopped replying", budget)
	}
	return fmt.Sprintf("no final response for %q within %s: the host stopped replying to this command", command, budget)
}

// start sends one command line with the next sequence number.
func (c *shellClient) start(t *testing.T, command string, fresh bool) {
	t.Helper()
	c.seq++
	raw, _ := json.Marshal(shellRequest{ID: c.seq, Cmd: command, Fresh: fresh})
	if _, err := c.in.Write(append(raw, '\n')); err != nil {
		t.Fatalf("write command: %v", err)
	}
}

// readReplies reads response lines until the final done response, a parse
// error, a host rejection, or the read error - or until budget expires, which
// returns ok=false (the caller decides how to fail: the reply stays uncounted
// because the goroutine may still hold c.reader). It is the single bounded
// read loop behind run, runWithin, and collect; parse/reject/read errors fail
// the test with the messages the callers always used. responses counts every
// non-empty line seen, the tally collect's callers assert on. The read runs
// in its own goroutine because only this call's timer - never the host - may
// decide when the case ends.
func (c *shellClient) readReplies(t *testing.T, budget time.Duration, command string) (shellReply, int, bool) {
	t.Helper()
	type outcome struct {
		reply     shellReply
		responses int
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		var reply shellReply
		var responses int
		for {
			line, err := c.reader.ReadBytes('\n')
			if len(line) > 0 {
				responses++
				var resp shellResponse
				if jerr := json.Unmarshal(line, &resp); jerr != nil {
					done <- outcome{err: fmt.Errorf("non-JSON line %q", line)}
					return
				}
				if resp.Error != "" {
					done <- outcome{err: fmt.Errorf("host rejected %q: %s", command, resp.Error)}
					return
				}
				reply.stdout += resp.Stdout
				reply.stderr += resp.Stderr
				if len(resp.Stdout) > reply.maxStdout {
					reply.maxStdout = len(resp.Stdout)
				}
				if resp.Done {
					reply.exit = resp.Exit
					done <- outcome{reply: reply, responses: responses}
					return
				}
			}
			if err != nil {
				done <- outcome{reply: reply, responses: responses, err: err}
				return
			}
		}
	}()
	select {
	case out := <-done:
		if out.err != nil {
			t.Fatalf("read shell output for %q: %v", command, out.err)
		}
		return out.reply, out.responses, true
	case <-time.After(budget):
		return shellReply{}, 0, false
	}
}

func (c *shellClient) run(t *testing.T, command string, fresh bool) shellReply {
	t.Helper()
	budget := c.budget()
	c.start(t, command, fresh)
	reply, _, ok := c.readReplies(t, budget, command)
	if !ok {
		t.Fatal(noFinalResponse(command, budget))
	}
	return reply
}

func waitServe(t *testing.T, rig *secureRig) {
	t.Helper()
	select {
	case <-rig.serveErr:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// waitConnClosed waits until the host's connection reports its own closure -
// the event that makes Serve tear the session down. The disconnect tests use
// it instead of folding "the relay delivered the close" and "Serve finished
// its local teardown" into one wall-clock deadline: under a load spike the
// first can be slow while the second is prompt, and a single deadline made
// the session look hung (TestDisconnectKillsRunningCommand/fresh saw
// "Serve did not return" once in whole-suite runs; Serve returns in ~1.5ms
// normally and the wait had already been event-driven).
func waitConnClosed(t *testing.T, rig *secureRig) {
	t.Helper()
	select {
	case <-rig.conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the host connection did not close after the agent disconnected")
	}
}

// requireServeReturned is a liveness guard, not a timing assertion: once the
// connection is closed Serve must return, but the test's product assertions
// (the killed process, the audit record) run against the observed teardown
// rather than against this deadline.
func requireServeReturned(t *testing.T, rig *secureRig) {
	t.Helper()
	select {
	case <-rig.serveErr:
	case <-time.After(30 * time.Second):
		t.Fatal("Serve did not return after the connection closed")
	}
}

func (c *shellClient) send(t *testing.T, id uint64, command string, fresh bool) {
	t.Helper()
	raw, _ := json.Marshal(shellRequest{ID: id, Cmd: command, Fresh: fresh})
	if _, err := c.in.Write(append(raw, '\n')); err != nil {
		t.Fatalf("write command: %v", err)
	}
}

// reply reads JSON lines until a final done response. Unlike readReplies it
// sends nothing (the caller used send) and returns rejection frames as the
// final response instead of failing (the replay/conflict cases assert on
// Error). The read is bounded by the same per-client budget so a host that
// stops replying fails this one case in seconds instead of hanging the
// package until the go test global timeout.
func (c *shellClient) reply(t *testing.T) shellResponse {
	t.Helper()
	type outcome struct {
		resp shellResponse
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		var last shellResponse
		for {
			line, err := c.reader.ReadBytes('\n')
			if len(line) > 0 {
				if json.Unmarshal(line, &last) != nil {
					done <- outcome{err: fmt.Errorf("host sent a non-JSON line: %q", line)}
					return
				}
				if last.Done {
					done <- outcome{resp: last}
					return
				}
			}
			if err != nil {
				done <- outcome{resp: last, err: err}
				return
			}
		}
	}()
	select {
	case out := <-done:
		if out.err != nil {
			t.Fatalf("read shell reply: %v", out.err)
		}
		return out.resp
	case <-time.After(c.budget()):
		t.Fatal(noFinalResponse("", c.budget()))
		return shellResponse{}
	}
}

// waitAudit polls (for up to 3s) until the sink has recorded at least the
// given number of command start / result / unknown frames. The comparison is
// a lower bound - s >= starts && r >= results && u >= unknowns - so passing
// results=0 is satisfied even by a session that recorded extra results, and a
// missing record is only detectable through the counts one asked for. To pin
// "no more than this", assert on the snapshot itself: the commandResults()
// exact count at the end of TestTTLKillsRunningCommand is that pattern.
func waitAudit(t *testing.T, sink *testAuditSink, starts, results, unknowns int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s, r, u := sink.counts()
		if s >= starts && r >= results && u >= unknowns {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s, r, u := sink.counts()
	t.Fatalf("audit counts = %d starts / %d results / %d unknowns, want >= %d/%d/%d", s, r, u, starts, results, unknowns)
}

func TestDuplicateCommandIDIsIdempotent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)
	marker := filepath.Join(t.TempDir(), "runs")
	command := "echo run >> " + marker

	shell.send(t, 1, command, false)
	first := shell.reply(t)
	if first.Exit != 0 {
		t.Fatalf("first execution exit = %d", first.Exit)
	}
	shell.send(t, 1, command, false)
	retry := shell.reply(t)
	if retry.Error != "" || retry.Exit != 0 {
		t.Fatalf("retry = %+v, want the recorded result", retry)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if lines := strings.Count(string(data), "run"); lines != 1 {
		t.Fatalf("command ran %d times, want 1", lines)
	}
	waitAudit(t, rig.audit, 1, 1, 0)

	// The same id with different content must be refused without executing.
	shell.send(t, 1, "echo other >> "+marker, false)
	conflict := shell.reply(t)
	if conflict.Error == "" {
		t.Fatalf("conflicting retry was accepted: %+v", conflict)
	}
	data, _ = os.ReadFile(marker)
	if lines := strings.Count(string(data), "run"); lines != 1 {
		t.Fatalf("conflicting retry executed the command: %d runs", lines)
	}
	if strings.Contains(string(data), "other") {
		t.Fatal("conflicting retry executed the new command")
	}
	waitAudit(t, rig.audit, 1, 1, 0)
}

func TestDisconnectKillsRunningCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process-group assertions; the Windows counterpart is TestWindowsDisconnectKillsProcessTree")
	}
	for _, fresh := range []bool{false, true} {
		name := "persistent"
		if fresh {
			name = "fresh"
		}
		t.Run(name, func(t *testing.T) {
			rig := newSecureRig(t)
			shell := dialShell(t, rig)
			pidFile := filepath.Join(t.TempDir(), "pid")
			shell.send(t, 1, "echo $$ > "+pidFile+"; sleep 30", fresh)

			var pid int
			deadline := time.Now().Add(3 * time.Second)
			for {
				raw, err := os.ReadFile(pidFile)
				if err == nil {
					pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
					if pid > 0 {
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatal("command never started")
				}
				time.Sleep(10 * time.Millisecond)
			}

			_ = rig.agentWS.Close(websocket.StatusNormalClosure, "probe")
			waitConnClosed(t, rig)

			deadline = time.Now().Add(3 * time.Second)
			for !processGone(pid) {
				if time.Now().After(deadline) {
					t.Fatalf("process %d still alive after disconnect", pid)
				}
				time.Sleep(20 * time.Millisecond)
			}
			waitAudit(t, rig.audit, 1, 0, 1)
			requireServeReturned(t, rig)
		})
	}
}

func TestTTLKillsRunningCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process-group assertions")
	}
	rig := newSecureRigWith(t, 2*time.Second, Options{SFTP: SFTPSubsystem, AuditTimeout: 2 * time.Second})
	shell := dialShell(t, rig)
	pidFile := filepath.Join(t.TempDir(), "pid")
	shell.send(t, 1, "echo $$ > "+pidFile+"; sleep 30", false)

	var pid int
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err := os.ReadFile(pidFile)
		if err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if pid > 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("command never started")
		}
		time.Sleep(10 * time.Millisecond)
	}

	waitServe(t, rig)
	deadline = time.Now().Add(3 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d survived the TTL teardown", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitAudit(t, rig.audit, 1, 0, 1)
	// waitAudit is a lower-bound poll (s >= starts && r >= results && u >=
	// unknowns), so the results=0 above is also satisfied by a session that
	// recorded extra result frames. Pin what the audit actually holds for this
	// session instead: no result frame at all, completed or aborted. The killed
	// command must show up only as the unknown the close sweep wrote.
	//
	// The pin watches the recorded set, not whether the host intended to report:
	// a report made after the session is gone cannot reach the audit anyway.
	// Measured with temporary injections: forcing the teardown branch to call
	// resultAfterRelease with a live context left the recorded set at 0 (the
	// write fails once the session connection is closed, audit.go:607-619), and
	// relaxing the relay's pending-start check on top of that changed nothing,
	// which rules out "delivered but dropped" (wshandler.go:1023-1025, refused
	// at :854-855). So an extra completed result can only reach the audit while
	// the session is still connected, which is exactly what this asserts.
	if results := rig.audit.commandResults(); len(results) != 0 {
		t.Fatalf("command result frames recorded for the TTL session = %d (%s), want 0", len(results), results[0])
	}
}

func TestSSHAuthenticationAndShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions; Windows shell is covered on a real machine")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	out := shell.run(t, "echo hello", false)
	if !strings.Contains(out.stdout, "hello") || out.exit != 0 {
		t.Fatalf("echo hello: %+v", out)
	}
	out = shell.run(t, "false", false)
	if out.exit != 1 || strings.TrimSpace(out.stdout) != "" {
		t.Fatalf("false: %+v", out)
	}
	out = shell.run(t, "echo one\necho two\necho three", false)
	for _, want := range []string{"one", "two", "three"} {
		if !strings.Contains(out.stdout, want) {
			t.Fatalf("multiline command output missing %q: %+v", want, out)
		}
	}
	out = shell.run(t, `echo "a 'b' c"`, false)
	if !strings.Contains(out.stdout, "a 'b' c") || out.exit != 0 {
		t.Fatalf("quoted: %+v", out)
	}
	out = shell.run(t, `printf '中文第一行\n第二行\n'`, false)
	if !strings.Contains(out.stdout, "中文第一行") || !strings.Contains(out.stdout, "第二行") {
		t.Fatalf("UTF-8 output: %+v", out)
	}
	out = shell.run(t, "exit 3", false)
	if out.exit != 3 {
		t.Fatalf("exit 3 reported %d", out.exit)
	}
	shell.run(t, "cd /tmp", false)
	out = shell.run(t, "pwd", false)
	if !strings.Contains(out.stdout, "/tmp") {
		t.Fatalf("cwd not preserved: %+v", out)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if starts, results, _ := rig.audit.counts(); starts >= 8 && results >= 8 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	starts, results, _ := rig.audit.counts()
	t.Fatalf("audit sink saw %d starts / %d results, want at least 8 each", starts, results)
}

// countingReader records how many bytes the pump pulled from the pipe.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// TestLinePumpStopsReadingWithStalledConsumer pins the memory bound: with the
// consumer stalled the pump must stop reading the pipe once it has one chunk
// to deliver, however long the line turns out to be. A buffered queue
// multiplied the cost of a single huge line by its depth; an unbounded
// ReadBytes line grew with the output itself.
func TestLinePumpStopsReadingWithStalledConsumer(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	cr := &countingReader{r: pr}
	pump := startLinePump(bufio.NewReader(cr))
	defer pump.close()

	go func() {
		// 8 MiB without any newline: the pathological single line.
		_, _ = pw.Write(bytes.Repeat([]byte("x"), 8<<20))
	}()

	deadline := time.Now().Add(5 * time.Second)
	for cr.n.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)

	got := cr.n.Load()
	if got == 0 {
		t.Fatal("linePump read nothing")
	}
	// The bound is deliberately looser than hostOutputChunkBytes: the test
	// pins the observable contract (a chunk, not a line), not the constant.
	const maxChunk = 64 << 10
	if got > 2*maxChunk {
		t.Fatalf("linePump consumed %d bytes with a stalled consumer, want at most one chunk (<= %d)", got, maxChunk)
	}

	// The one held chunk must still be deliverable, and within the bound.
	select {
	case item, ok := <-pump.ch:
		if !ok {
			t.Fatal("linePump channel closed while a chunk was pending")
		}
		if len(item.data) == 0 || len(item.data) > maxChunk {
			t.Fatalf("delivered chunk = %d bytes, want 1..%d", len(item.data), maxChunk)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending chunk was never delivered")
	}
}

// TestLinePumpChunksOverlongLines covers the single-line output fix: a
// multi-megabyte line without newlines arrives as a sequence of chunks no
// larger than hostOutputChunkBytes, byte-for-byte intact, and the line that
// follows (the sentinel shape) is still delivered as a whole line of its own.
func TestLinePumpChunksOverlongLines(t *testing.T) {
	const lineSize = 4 << 20
	pr, pw := io.Pipe()
	pump := startLinePump(bufio.NewReader(pr))
	defer pump.close()

	input := append(bytes.Repeat([]byte("x"), lineSize), []byte("\n__QR_marker_1__3\nafter\n")...)
	go func() {
		_, _ = pw.Write(input)
		_ = pw.Close()
	}()

	var got bytes.Buffer
	maxItem := 0
	var sentinelSeq uint64
	var sentinelExit int
	for item := range pump.ch {
		if len(item.data) > 0 {
			got.Write(item.data)
			if len(item.data) > maxItem {
				maxItem = len(item.data)
			}
			if seq, exit, ok := parseSentinelLine(string(item.data), "marker"); ok {
				sentinelSeq, sentinelExit = seq, exit
			}
		}
	}
	if !bytes.Equal(got.Bytes(), input) {
		t.Fatalf("pump delivered %d bytes, want %d (content differs)", got.Len(), len(input))
	}
	const maxChunk = 64 << 10
	if maxItem > maxChunk {
		t.Fatalf("largest pump item = %d bytes, want <= %d", maxItem, maxChunk)
	}
	if sentinelSeq != 1 || sentinelExit != 3 {
		t.Fatalf("sentinel line was not delivered whole: seq=%d exit=%d", sentinelSeq, sentinelExit)
	}
}

// collect sends one command and accumulates its streamed stdout, the number
// of response lines the host emitted, and the exit code. Response count is
// what shows whether output was batched into larger SSH writes.
func (c *shellClient) collect(t *testing.T, command string, fresh bool) (stdout string, responses, exit int) {
	t.Helper()
	budget := c.budget()
	c.start(t, command, fresh)
	reply, responses, ok := c.readReplies(t, budget, command)
	if !ok {
		t.Fatal(noFinalResponse(command, budget))
	}
	return reply.stdout, responses, reply.exit
}

func countOutputLines(s string) int {
	return strings.Count(strings.TrimRight(s, "\n"), "\n") + 1
}

// TestSSHPersistentOutputIsBatched pins the frame-rate fix: seq 1 5000 is one
// short line per SSH write without batching, which is exactly the burst that
// filled the relay's stream queue. With 32 KiB batches the same output must
// cross the channel in a handful of responses while every line survives.
func TestSSHPersistentOutputIsBatched(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	out, responses, exit := shell.collect(t, "seq 1 5000", false)
	if exit != 0 {
		t.Fatalf("seq 1 5000 exit = %d", exit)
	}
	if got := countOutputLines(out); got != 5000 {
		t.Fatalf("seq 1 5000 produced %d lines, want 5000", got)
	}
	if !strings.HasSuffix(strings.TrimRight(out, "\n"), "5000") {
		t.Fatalf("seq output does not end at 5000: %q", tail(out, 16))
	}
	if responses > 500 {
		t.Fatalf("seq 1 5000 took %d response lines; output is not batched", responses)
	}
}

// TestPersistentShellOutputStripsSentinelFraming pins P3: the wrapper's
// leading newline before the sentinel is framing, not command output. `echo
// hello` must yield "hello\n", a command without a trailing newline must
// yield its bytes unchanged (no invented newline), and a trailing blank line
// that belongs to the output must survive.
func TestPersistentShellOutputStripsSentinelFraming(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	cases := []struct {
		name    string
		command string
		want    string
	}{
		{"echo newline", "echo hello", "hello\n"},
		{"no trailing newline", "printf abc", "abc"},
		{"trailing blank line kept", `printf 'a\n\n'`, "a\n\n"},
		{"multiple lines", `printf 'a\nb\n'`, "a\nb\n"},
		{"empty output", "true", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply := shell.run(t, tc.command, false)
			if reply.exit != 0 {
				t.Fatalf("%q exit = %d, want 0", tc.command, reply.exit)
			}
			if reply.stdout != tc.want {
				t.Fatalf("%q stdout = %q, want %q", tc.command, reply.stdout, tc.want)
			}
		})
	}
}

// TestPersistentShellLargeOutputKeepsFinalNewline covers the same framing
// rule across a batch flush: the last newline is held back until the sentinel
// arrives even when earlier output already crossed the batch threshold.
func TestPersistentShellLargeOutputKeepsFinalNewline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	var want strings.Builder
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&want, "%d\n", i)
	}
	out, _, exit := shell.collect(t, "seq 1 5000", false)
	if exit != 0 {
		t.Fatalf("seq 1 5000 exit = %d, want 0", exit)
	}
	if out != want.String() {
		t.Fatalf("seq 1 5000 output differs from expected (len %d vs %d, tail %q)", len(out), want.Len(), tail(out, 16))
	}
}

// TestPersistentShellHugeLineStaysBounded covers single-line output end to
// end: a command printing 3 MiB without a newline must arrive byte-for-byte in
// responses that each carry at most a batch (the pump chunks the line instead
// of accumulating it), and the command must still finish, which proves the
// sentinel behind the giant line was recognized.
//
// The read goes through shell.run, the same bounded reply read every other
// shellClient caller uses: the loop used to be a private unbounded
// ReadBytes('\n') loop that ignored replyBudget entirely, so a host that
// stopped replying mid-giant-line hung this case into the go test global
// timeout (item 209, PR #50).
func TestPersistentShellHugeLineStaysBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	const total = 3 << 20
	reply := shell.run(t, fmt.Sprintf("head -c %d /dev/zero | tr '\\0' a", total), false)
	if reply.exit != 0 {
		t.Fatalf("exit = %d, want 0", reply.exit)
	}
	if len(reply.stdout) != total {
		t.Fatalf("output = %d bytes, want %d", len(reply.stdout), total)
	}
	if strings.Trim(reply.stdout, "a") != "" {
		t.Fatal("output contains bytes other than the expected 'a'")
	}
	const limit = 128 << 10
	if reply.maxStdout > limit {
		t.Fatalf("one response carried %d stdout bytes, want <= %d", reply.maxStdout, limit)
	}
}

// TestSSHFreshLongOutputCompletes covers the pipe-order bug: cmd.Wait closes
// the stdout/stderr pipes, so waiting before the readers reach EOF truncates
// a large output while still reporting exit 0.
func TestSSHFreshLongOutputCompletes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	out, _, exit := shell.collect(t, "seq 1 20000", true)
	if exit != 0 {
		t.Fatalf("fresh seq 1 20000 exit = %d", exit)
	}
	if got := countOutputLines(out); got != 20000 {
		t.Fatalf("fresh seq 1 20000 produced %d lines, want 20000 (truncated)", got)
	}
	if !strings.HasSuffix(strings.TrimRight(out, "\n"), "20000") {
		t.Fatalf("fresh output does not end at 20000: %q", tail(out, 16))
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func TestSSHFreshExec(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	out := shell.run(t, "echo fresh-exec; cd /tmp; pwd", true)
	if !strings.Contains(out.stdout, "fresh-exec") || out.exit != 0 {
		t.Fatalf("fresh exec: %+v", out)
	}
	// A fresh exec must not leak its cwd into the persistent shell.
	out = shell.run(t, "echo persistent", false)
	if !strings.Contains(out.stdout, "persistent") || strings.Contains(out.stdout, "/tmp") {
		t.Fatalf("persistent shell state changed by fresh exec: %+v", out)
	}
}

// TestShellCommandNamesBackpressureTimeout pins the client-visible command
// error at the sshd refusal: a command that waits out the admission
// backpressure must report the wait bound and that the command did not run.
// A live in-flight result would hard-pause the gate first, so the backpressure
// wording is reachable on this path only while the relay control write stalls;
// this drives the same response composition the client receives.
func TestShellCommandNamesBackpressureTimeout(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 40*time.Millisecond)
	pendingResultFor(gate, auditKindCommand, 1)

	svc := &sshService{
		ctx:     context.Background(),
		audit:   gate,
		results: make(map[uint64]*requestRecord),
	}
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	var sh *persistentShell
	svc.handleShellRequest(enc, shellRequest{ID: 2, Cmd: "echo must-not-run"}, &sh,
		func() error {
			t.Fatal("the shell started despite the audit refusal")
			return nil
		}, new(atomic.Uint64), make(chan struct{}))

	var reply shellResponse
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
		t.Fatalf("decode reply %q: %v", out.String(), err)
	}
	const want = "上一条审计结果在 40ms 内未落盘确认，命令未执行"
	if reply.Error != want {
		t.Fatalf("command error = %q, want %q", reply.Error, want)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Fatalf("start frame sent without the previous result confirmed: %+v", frames)
	}
}

// TestSequentialOpsWaitForResultAck reproduces the 81.4 field report: an agent
// issues exec, push and pull back to back. The command's result ack is still in
// flight when the next transfer begins, and the transfer must wait for it
// instead of being refused with "上一条审计结果在 … 内未落盘确认".
func TestSequentialOpsWaitForResultAck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path assertions; Windows covered on a real machine")
	}
	// This case alone uses a larger audit timeout: the test holds a result ack
	// while the transfer waits, so slow scheduling must not turn the wait into
	// a timeout. The other rigs explicitly use 2s; the production default is 10s.
	rig := newSecureRigWith(t, time.Minute, Options{SFTP: SFTPSubsystem, AuditTimeout: 5 * time.Second})
	client := dialSSHClient(t, rig)
	shell := openShellOn(t, client)
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	t.Cleanup(func() { sftpClient.Close() })

	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	content := "连续审计 sequential\n"
	if err := os.WriteFile(src, []byte(content), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	remote := filepath.Join(dir, "remote.txt")

	release := rig.audit.holdResults()
	t.Cleanup(release)
	shell.send(t, 1, "true", false)
	if reply := shell.reply(t); reply.Error != "" || reply.Exit != 0 {
		t.Fatalf("exec reply = %+v", reply)
	}
	// The result is durably recorded but its ack is held, so the host still
	// counts it as in flight while the transfer below starts. Wait for the
	// record rather than for a fixed delay.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, results, _ := rig.audit.counts(); results >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("exec result never reached the audit sink")
		}
		time.Sleep(2 * time.Millisecond)
	}

	pushed := make(chan error, 1)
	go func() { pushed <- agent.Push(sftpClient, src, remote) }()

	// While the ack is held the push must neither fail nor begin transferring.
	// Poll the push outcome and the file-start records for a generous window:
	// the window only decides when to release, so a slow scheduler shortens it
	// but can never fail the test; any early return is a real failure.
	window := time.Now().Add(2 * time.Second)
	for time.Now().Before(window) {
		select {
		case err := <-pushed:
			t.Fatalf("push returned while the exec result ack was in flight: %v", err)
		default:
		}
		if starts, _, _ := rig.audit.fileCounts(); starts != 0 {
			t.Fatal("file start was recorded before the exec result was confirmed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	release()
	select {
	case err := <-pushed:
		if err != nil {
			t.Fatalf("push after the result ack: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("push did not finish after the result ack arrived")
	}
	if got, err := os.ReadFile(remote); err != nil || string(got) != content {
		t.Fatalf("pushed content = %q, err %v", got, err)
	}

	pulled := filepath.Join(dir, "pulled.txt")
	if err := agent.Pull(sftpClient, remote, pulled); err != nil {
		t.Fatalf("pull right after the push: %v", err)
	}
	if got, err := os.ReadFile(pulled); err != nil || string(got) != content {
		t.Fatalf("pulled content = %q, err %v", got, err)
	}
	waitFileAudit(t, rig.audit, 2, 2, 0)
}

func TestSSHRejectsUnauthorizedKey(t *testing.T) {
	rig := newSecureRig(t)

	wrongSigner, _ := newAgentKey(t)
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(wrongSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	if _, _, _, err := ssh.NewClientConn(rig.agentD.Stream(), "quickrelay", cfg); err == nil {
		t.Fatal("SSH handshake succeeded with an unauthorized key")
	}
}

func TestSessionTTLUsesApprovalDeadline(t *testing.T) {
	rig := newSecureRigWith(t, 800*time.Millisecond, Options{SessionTTL: 10 * time.Second})
	start := time.Now()
	waitServe(t, rig)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Serve ran %v, want the approval deadline (800ms) rather than Options.SessionTTL", elapsed)
	}
}

func TestDisconnectKillsEveryAcceptedShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process-group assertions")
	}
	rig := newSecureRig(t)
	client := dialSSHClient(t, rig)
	first := openShellOn(t, client)
	second := openShellOn(t, client)

	dir := t.TempDir()
	pidFiles := []string{filepath.Join(dir, "one.pid"), filepath.Join(dir, "two.pid")}
	// Command ids are monotonic per SSH session: the host's replay watermark
	// rejects an id at or below one it has already accepted from another
	// channel. Send the first shell's command and wait until it is admitted
	// and running (its pid file exists) before sending the second, so the two
	// concurrent shell channels cannot overtake each other's id.
	first.send(t, 1, "echo $$ > "+pidFiles[0]+"; sleep 30", false)
	pids := []int{waitShellPID(t, first, pidFiles[0])}
	second.send(t, 2, "echo $$ > "+pidFiles[1]+"; sleep 30", false)
	pids = append(pids, waitShellPID(t, second, pidFiles[1]))

	_ = rig.agentWS.Close(websocket.StatusNormalClosure, "probe")
	waitConnClosed(t, rig)

	for _, pid := range pids {
		deadline := time.Now().Add(3 * time.Second)
		for !processGone(pid) {
			if time.Now().After(deadline) {
				t.Fatalf("process %d from an accepted shell stayed alive", pid)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitAudit(t, rig.audit, 2, 0, 2)
	requireServeReturned(t, rig)
}

// waitShellPID waits for a shell command's pid file to appear. The command
// writes the file after the host admitted and started it, so the file is the
// condition; the timeout only bounds a hang. A response from the host (for
// example a stale-id refusal) is reported as the failure reason instead of
// hiding behind the timeout.
func waitShellPID(t *testing.T, shell *shellClient, path string) int {
	t.Helper()
	responses := make(chan string, 1)
	go func() {
		line, err := shell.reader.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			responses <- fmt.Sprintf("<read error: %v>", err)
			return
		}
		responses <- strings.TrimSpace(line)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if raw, err := os.ReadFile(path); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(raw))); pid > 0 {
				return pid
			}
		}
		select {
		case line := <-responses:
			failShellResponse(t, path, line)
		default:
		}
		if time.Now().After(deadline) {
			select {
			case line := <-responses:
				failShellResponse(t, path, line)
			default:
			}
			t.Fatalf("shell command never wrote pid file %s and the host sent no response (still running or silent)", filepath.Base(path))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// failShellResponse turns a host reply received before the pid file into a
// failure carrying the host's own error text when present.
func failShellResponse(t *testing.T, path, line string) {
	t.Helper()
	var resp shellResponse
	if err := json.Unmarshal([]byte(line), &resp); err == nil && resp.Error != "" {
		t.Fatalf("shell command rejected before writing pid file %s: %s (exit %d)", filepath.Base(path), resp.Error, resp.Exit)
	}
	t.Fatalf("shell response before pid file %s: %s", filepath.Base(path), line)
}

func TestEvictedCommandIDIsRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)
	marker := filepath.Join(t.TempDir(), "runs")
	command := "echo run >> " + marker

	shell.send(t, 1, command, false)
	if r := shell.reply(t); r.Exit != 0 {
		t.Fatalf("first command exit = %d", r.Exit)
	}
	// Fill the 256-entry replay window so id 1 is evicted.
	for id := uint64(2); id <= 257; id++ {
		shell.send(t, id, "true", false)
		if r := shell.reply(t); r.Error != "" {
			t.Fatalf("command %d: %s", id, r.Error)
		}
	}
	shell.send(t, 1, command, false)
	stale := shell.reply(t)
	if stale.Error == "" {
		t.Fatalf("evicted command id was accepted: %+v", stale)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if lines := strings.Count(string(data), "run"); lines != 1 {
		t.Fatalf("evicted id re-executed the command: %d runs", lines)
	}
}

func TestCommandIDWatermarkIsPerSession(t *testing.T) {
	newService := func() *sshService {
		return &sshService{results: make(map[uint64]*requestRecord)}
	}
	a := newService()
	b := newService()
	if _, admission := a.beginRequest(shellRequest{ID: 5, Cmd: "x"}); admission != admitNew {
		t.Fatalf("first session admission = %v, want new", admission)
	}
	if _, admission := b.beginRequest(shellRequest{ID: 5, Cmd: "x"}); admission != admitNew {
		t.Fatalf("second session admission = %v, want new", admission)
	}
}

func TestInflightRequestsAreBounded(t *testing.T) {
	svc := &sshService{results: make(map[uint64]*requestRecord)}
	admitted := 0
	for id := uint64(1); id <= 10000; id++ {
		_, admission := svc.beginRequest(shellRequest{ID: id, Cmd: "x"})
		switch admission {
		case admitNew:
			admitted++
		case admitBusy:
		default:
			t.Fatalf("id %d admission = %v, want new or busy", id, admission)
		}
	}
	if admitted != maxInflightRequests {
		t.Fatalf("admitted %d uncompleted requests, want %d", admitted, maxInflightRequests)
	}
	if svc.inflight != maxInflightRequests || len(svc.results) != maxInflightRequests || len(svc.resultOrder) != maxInflightRequests {
		t.Fatalf("in-flight state = %d/%d/%d, want %d each", svc.inflight, len(svc.results), len(svc.resultOrder), maxInflightRequests)
	}

	// Releasing one slot admits a new id, and an id rejected only because of
	// the cap can be retried once capacity is free (the watermark did not move).
	svc.completeRequest(svc.results[1], 0, "")
	if _, admission := svc.beginRequest(shellRequest{ID: 65, Cmd: "x"}); admission != admitNew {
		t.Fatalf("retry after capacity freed = %v, want new", admission)
	}
	if svc.inflight != maxInflightRequests {
		t.Fatalf("inflight after refill = %d, want %d", svc.inflight, maxInflightRequests)
	}
}

// runWithin sends one command and waits at most timeout for its final
// response, reporting ok=false instead of hanging when the host never
// completes the command.
func (c *shellClient) runWithin(t *testing.T, timeout time.Duration, command string, fresh bool) (shellReply, bool) {
	t.Helper()
	c.start(t, command, fresh)
	reply, _, ok := c.readReplies(t, timeout, command)
	return reply, ok
}

// qrShellReadBoundChildEnv selects the child mode of
// TestShellClientReadsAreBounded: run/collect/reply report a bound overrun
// through t.Fatal, so each mode must be observed from a child test process
// while the parent asserts on its exit status, output, and wall clock (item
// 209, PR #50: the shared-read counterpart of the bounded helpers from items
// 194/202).
const qrShellReadBoundChildEnv = "QR_SHELL_READ_BOUND_CHILD"

// shellReadProbeBudget is the tiny budget the children inject through
// replyBudget, so the pinned failure arrives in seconds instead of the
// suite paying shellReplyBudget.
const shellReadProbeBudget = 2 * time.Second

// shellReadSilentCommand never completes within the probe budget: the
// persistent shell runs it in the foreground, so the sentinel wrapper never
// reaches its epilogue until the sleep finishes. 20s is ten times the probe
// budget (a bounded child must fail at ~2s, not ~20s) and sits past the
// parent's 15s elapsed limit, so an unbounded child trips that check instead
// of coming back quietly with the late reply; it stays far below the
// parent's 60s ctx cap, and the shell still exits on its own shortly after.
const shellReadSilentCommand = "sleep 20"

// TestShellClientReadsAreBounded pins that run, collect, and reply each fail
// their own case at the per-client budget when the host stops answering in
// time, instead of hanging the package into the go test global timeout where
// every other case's result is lost with it.
//
// What the red state actually looks like (each loop was unbounded in turn to
// observe it): the child does NOT hang until the parent's cap. The injected
// sleep finishes at ~20s, the late final reply unblocks the unbounded read,
// the child then hits its own fallback assertion ("<method> returned without
// failing the test: the reply read is not bounded") and exits, and the
// parent's elapsed check below goes red because ~20s is past the 15s limit -
// that branch is the primary discriminator for an unbounded read. The string
// assertions are the discriminator for a bound that exists but is wrong (a
// different duration, or a failure that does not name the budget). ctx's 60s
// cap fires only if the child hangs outright (no timer and a host that never
// replies at all), which the 20s command cannot produce on its own.
func TestShellClientReadsAreBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the silent-command shape is POSIX shell syntax; the bound lives in the shared read loops every platform uses")
	}
	switch mode := os.Getenv(qrShellReadBoundChildEnv); mode {
	case "run":
		rig := newSecureRig(t)
		shell := dialShell(t, rig)
		shell.replyBudget = shellReadProbeBudget
		shell.run(t, shellReadSilentCommand, false)
		t.Fatalf("shell.run returned without failing the test: the reply read is not bounded")
	case "collect":
		rig := newSecureRig(t)
		shell := dialShell(t, rig)
		shell.replyBudget = shellReadProbeBudget
		shell.collect(t, shellReadSilentCommand, false)
		t.Fatalf("shell.collect returned without failing the test: the reply read is not bounded")
	case "reply":
		rig := newSecureRig(t)
		shell := dialShell(t, rig)
		shell.replyBudget = shellReadProbeBudget
		shell.send(t, 1, shellReadSilentCommand, false)
		shell.reply(t)
		t.Fatalf("shell.reply returned without failing the test: the reply read is not bounded")
	case "":
		// Not the child: run the parent checks below.
	default:
		t.Fatalf("unknown %s mode %q", qrShellReadBoundChildEnv, mode)
	}

	for _, probe := range []struct {
		mode        string
		wantFailure string
	}{
		{mode: "run", wantFailure: `no final response for "sleep 20" within 2s`},
		{mode: "collect", wantFailure: `no final response for "sleep 20" within 2s`},
		{mode: "reply", wantFailure: "no final response within 2s: the host stopped replying"},
	} {
		t.Run(probe.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0],
				"-test.run=^TestShellClientReadsAreBounded$", "-test.count=1", "-test.v")
			child.Env = append(os.Environ(), qrShellReadBoundChildEnv+"="+probe.mode)
			start := time.Now()
			out, err := child.CombinedOutput()
			elapsed := time.Since(start)
			if ctx.Err() == context.DeadlineExceeded {
				t.Fatalf("child test process did not exit within 60s; %s hung instead of failing at its budget:\n%s", probe.mode, truncForLog(string(out)))
			}
			if err == nil {
				t.Fatalf("child test process exited 0; %s was expected to fail the case through t.Fatal:\n%s", probe.mode, truncForLog(string(out)))
			}
			// 15s is 7.5x the child's 2s probe budget: a bounded child fails
			// at ~2s, while an unbounded one returns only after the 20s sleep
			// ends. The limit sits between the two so the check is reachable
			// and still leaves a slow runner wide headroom.
			if elapsed > 15*time.Second {
				t.Fatalf("child test process took %s, want a failure near the child's 2s budget (not the %s's own 20s): %s", elapsed, shellReadSilentCommand, probe.mode)
			}
			output := string(out)
			for _, want := range []string{
				"--- FAIL: TestShellClientReadsAreBounded",
				probe.wantFailure,
				"the host stopped replying",
			} {
				if !strings.Contains(output, want) {
					t.Fatalf("%s child output lacks %q:\n%s", probe.mode, want, truncForLog(output))
				}
			}
		})
	}
}

// TestPersistentShellRedirectedStdoutDoesNotLeakSentinel covers P3-6: after a
// command redirects the persistent shell's fd 1 to stderr, the sentinel used to
// land on stderr (leaking the session marker into stderr_tail) and the command
// never completed because the host reads the sentinel from stdout. The
// sentinel now travels on fd 9, so the command completes, stderr_tail stays
// clean and the next command works.
func TestPersistentShellRedirectedStdoutDoesNotLeakSentinel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	reply, ok := shell.runWithin(t, 5*time.Second, "exec 1>&2; true", false)
	if !ok {
		t.Fatal("exec 1>&2; true did not complete; the sentinel left the host stdout reader")
	}
	if reply.exit != 0 {
		t.Fatalf("exec 1>&2; true exit = %d, want 0", reply.exit)
	}
	if strings.Contains(reply.stdout, sentinelPrefix) || strings.Contains(reply.stderr, sentinelPrefix) {
		t.Fatalf("sentinel leaked to the agent: stdout=%q stderr=%q", reply.stdout, reply.stderr)
	}

	// The sleep keeps the command open past one stderr flush tick so the
	// stderr batch arrives before the done response.
	reply, ok = shell.runWithin(t, 5*time.Second, "echo after-redirect >&2; sleep 0.1", false)
	if !ok {
		t.Fatal("command after stdout redirect did not complete")
	}
	if reply.exit != 0 {
		t.Fatalf("echo after-redirect exit = %d, want 0", reply.exit)
	}
	if !strings.Contains(reply.stdout+reply.stderr, "after-redirect") {
		t.Fatalf("output after redirect lost: stdout=%q stderr=%q", reply.stdout, reply.stderr)
	}
	if strings.Contains(reply.stdout, sentinelPrefix) || strings.Contains(reply.stderr, sentinelPrefix) {
		t.Fatalf("sentinel leaked to the agent: stdout=%q stderr=%q", reply.stdout, reply.stderr)
	}

	// Fresh exec is independent of the persistent shell's fd state.
	reply, ok = shell.runWithin(t, 5*time.Second, "echo fresh-after-redirect", true)
	if !ok || reply.exit != 0 || !strings.Contains(reply.stdout, "fresh-after-redirect") {
		t.Fatalf("fresh exec after redirect: ok=%v reply=%+v", ok, reply)
	}
}

// TestForgedSentinelLineDoesNotCompleteCommand covers the marker check in
// parseSentinelLine: a command that prints a marker-shaped line with the right
// sequence number but the wrong session marker is ordinary output and must not
// complete the command early.
func TestForgedSentinelLineDoesNotCompleteCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	reply, ok := shell.runWithin(t, 5*time.Second, "printf '__QR_forged_1__0\\n'; echo real-output", false)
	if !ok {
		t.Fatal("command with a forged sentinel line did not complete")
	}
	if reply.exit != 0 {
		t.Fatalf("forged sentinel command exit = %d, want 0", reply.exit)
	}
	if !strings.Contains(reply.stdout, "real-output") {
		t.Fatalf("forged sentinel line completed the command early: stdout=%q", reply.stdout)
	}
}

// TestStderrPumpSwallowsHostSentinel is defense in depth: even if the sentinel
// line reaches stderr (for example a shell that routed fd 9 output there), the
// stderr pump drops the line carrying the session's own marker while forwarding
// ordinary stderr and marker-shaped lines from command output.
func TestStderrPumpSwallowsHostSentinel(t *testing.T) {
	svc := &sshService{uuid: "session-uuid"}
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	input := "normal line\n" +
		sentinelLine("session-uuid", 4, 0) + "\n" +
		sentinelLine("other-marker", 4, 0) + "\n" +
		"after\n"
	lines := startLinePump(bufio.NewReader(strings.NewReader(input)))
	var currentID atomic.Uint64
	currentID.Store(7)
	done := make(chan struct{})
	go func() {
		svc.pumpStderr(enc, lines, &currentID)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pumpStderr did not finish at EOF")
	}
	var stderr strings.Builder
	for _, raw := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if raw == "" {
			continue
		}
		var resp shellResponse
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("non-JSON response %q: %v", raw, err)
		}
		stderr.WriteString(resp.Stderr)
	}
	got := stderr.String()
	if strings.Contains(got, sentinelLine("session-uuid", 4, 0)) {
		t.Fatalf("pumpStderr forwarded the host sentinel: %q", got)
	}
	if !strings.Contains(got, "normal line") || !strings.Contains(got, "after") {
		t.Fatalf("pumpStderr dropped ordinary stderr: %q", got)
	}
	if !strings.Contains(got, sentinelLine("other-marker", 4, 0)) {
		t.Fatalf("pumpStderr swallowed a marker-shaped line from command output: %q", got)
	}
}

// TestPersistentShellStdinIsDevNull covers P2-2: the wrapper line carrying the
// sentinel marker and sequence number follows the command on the shell's
// stdin, so the command must not be able to read it. With the command's stdin
// redirected to /dev/null, read gets EOF, the wrapper line never appears in
// output, and a command cannot forge an early sentinel or exit code.
func TestPersistentShellStdinIsDevNull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	reply, ok := shell.runWithin(t, 5*time.Second, "read line", false)
	if !ok {
		t.Fatal("read command did not complete")
	}
	if reply.exit != 1 {
		t.Fatalf("read from command stdin exit = %d, want 1 (EOF)", reply.exit)
	}

	reply, ok = shell.runWithin(t, 5*time.Second, `read line; printf 'LINE=[%s]\n' "$line"; echo real-output`, false)
	if !ok {
		t.Fatal("stdin probe command did not complete")
	}
	if reply.exit != 0 {
		t.Fatalf("stdin probe exit = %d, want 0", reply.exit)
	}
	combined := reply.stdout + reply.stderr
	if !strings.Contains(combined, "LINE=[]") || !strings.Contains(combined, "real-output") {
		t.Fatalf("command read wrapper data from stdin: %q", combined)
	}
	if strings.Contains(combined, "__QR_") || strings.Contains(combined, "printf") {
		t.Fatalf("wrapper line leaked through command stdin: %q", combined)
	}
}

// failingStdin makes the persistent shell's stdin write fail so the
// write-error refusal path can be exercised without a shell process.
type failingStdin struct{}

func (failingStdin) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (failingStdin) Close() error              { return nil }

// TestPersistentShellWriteFailureIsChinese pins that a failed write into the
// persistent shell's stdin is reported to the agent in Chinese, like the
// other host refusal lines.
func TestPersistentShellWriteFailureIsChinese(t *testing.T) {
	svc := &sshService{ctx: context.Background(), uuid: "testuuid"}
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	exit, alive, aborted := svc.runPersistent(shellRequest{ID: 7, Cmd: "echo hi"},
		&persistentShell{stdin: failingStdin{}}, enc, make(chan struct{}))
	if exit != 127 || alive || aborted {
		t.Fatalf("runPersistent = exit %d alive %v aborted %v, want 127 / false / false", exit, alive, aborted)
	}
	var reply shellResponse
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
		t.Fatalf("decode reply %q: %v", out.String(), err)
	}
	if reply.ID != 7 || !reply.Done || reply.Exit != 127 {
		t.Fatalf("reply = %+v, want id=7 done exit=127", reply)
	}
	const wantPrefix = "写入 shell 标准输入失败："
	if !strings.HasPrefix(reply.Error, wantPrefix) || !strings.Contains(reply.Error, io.ErrClosedPipe.Error()) {
		t.Fatalf("reply.Error = %q, want prefix %q carrying the underlying write error", reply.Error, wantPrefix)
	}
}
