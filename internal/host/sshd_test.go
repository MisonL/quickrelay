package host

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

type testAuditSink struct {
	mu       sync.Mutex
	fail     bool
	starts   []json.RawMessage
	results  []json.RawMessage
	unknowns []uint64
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

func (s *testAuditSink) RecordCommandResult(_ string, payload json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results = append(s.results, append(json.RawMessage(nil), payload...))
}

func (s *testAuditSink) RecordCommandUnknown(_ string, id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unknowns = append(s.unknowns, id)
}

func (s *testAuditSink) setFail(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = fail
}

func (s *testAuditSink) counts() (starts, results, unknowns int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.starts), len(s.results), len(s.unknowns)
}

type secureRig struct {
	store    *relay.Store
	server   *httptest.Server
	audit    *testAuditSink
	conn     *Conn
	signer   ssh.Signer
	agentFC  proto.FrameConn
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
	ws, fc, ready := connectAgent(t, srv, token, pubkey)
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
		agentFC:  fc,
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

// agentStream adapts the agent WebSocket to the io.ReadWriter SSH expects.
type agentStream struct {
	fc  proto.FrameConn
	ctx context.Context
	buf []byte
}

func (s *agentStream) Read(p []byte) (int, error) {
	for {
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			return n, nil
		}
		f, err := s.fc.ReadFrame(s.ctx)
		if err != nil {
			return 0, err
		}
		if f.Type == proto.FrameClose {
			return 0, io.EOF
		}
		if len(f.Binary) > 0 {
			s.buf = f.Binary
		}
	}
}

func (s *agentStream) Write(p []byte) (int, error) {
	if err := s.fc.WriteFrame(s.ctx, proto.Frame{Binary: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *agentStream) Close() error                       { return nil }
func (s *agentStream) LocalAddr() net.Addr                { return testAddr{} }
func (s *agentStream) RemoteAddr() net.Addr               { return testAddr{} }
func (s *agentStream) SetDeadline(t time.Time) error      { return nil }
func (s *agentStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *agentStream) SetWriteDeadline(t time.Time) error { return nil }

type testAddr struct{}

func (testAddr) Network() string { return "websocket" }
func (testAddr) String() string  { return "test" }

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
}

func dialShell(t *testing.T, rig *secureRig) *shellClient {
	t.Helper()
	stream := &agentStream{fc: rig.agentFC, ctx: context.Background()}
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(rig.signer)},
		HostKeyCallback: pinnedHostKey(t, rig.ready),
		Timeout:         5 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(stream, "quickrelay", cfg)
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	t.Cleanup(func() { client.Close() })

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

type shellReply struct {
	stdout string
	stderr string
	exit   int
}

func (c *shellClient) run(t *testing.T, command string, fresh bool) shellReply {
	t.Helper()
	c.seq++
	raw, _ := json.Marshal(shellRequest{ID: c.seq, Cmd: command, Fresh: fresh})
	if _, err := c.in.Write(append(raw, '\n')); err != nil {
		t.Fatalf("write command: %v", err)
	}
	var reply shellReply
	for {
		line, err := c.reader.ReadBytes('\n')
		if len(line) > 0 {
			var resp shellResponse
			if json.Unmarshal(line, &resp) != nil {
				t.Fatalf("host sent a non-JSON line: %q", line)
			}
			if resp.Error != "" {
				t.Fatalf("host rejected %q: %s", command, resp.Error)
			}
			reply.stdout += resp.Stdout
			reply.stderr += resp.Stderr
			if resp.Done {
				reply.exit = resp.Exit
				return reply
			}
		}
		if err != nil {
			t.Fatalf("read shell output for %q: %v", command, err)
		}
	}
}

func waitServe(t *testing.T, rig *secureRig) {
	t.Helper()
	select {
	case <-rig.serveErr:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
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

func TestSSHRejectsUnauthorizedKey(t *testing.T) {
	rig := newSecureRig(t)

	wrongSigner, _ := newAgentKey(t)
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(wrongSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	stream := &agentStream{fc: rig.agentFC, ctx: context.Background()}
	if _, _, _, err := ssh.NewClientConn(stream, "quickrelay", cfg); err == nil {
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
