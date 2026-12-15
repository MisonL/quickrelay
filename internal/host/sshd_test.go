package host

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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

type auditCollector struct {
	mu   sync.Mutex
	cmds []auditCommand
}

type auditCommand struct {
	Text string `json:"text"`
	Exit int    `json:"exit"`
}

func (a *auditCollector) RecordCommand(sessionID string, payload json.RawMessage) {
	var cmd auditCommand
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cmds = append(a.cmds, cmd)
}

func (a *auditCollector) snapshot() []auditCommand {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]auditCommand(nil), a.cmds...)
}

type secureRig struct {
	store  *relay.Store
	server *httptest.Server
	audit  *auditCollector
	conn   *Conn
	agent  wsPair
	cancel context.CancelFunc
}

type wsPair struct {
	ws *websocket.Conn
	pc *proto.Conn
}

func newSecureRig(t *testing.T) *secureRig {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	})
	audit := &auditCollector{}
	hand := relay.NewHandler(st, relay.HandlerConfig{
		ReconnectWindow: 200 * time.Millisecond,
		Audit:           audit,
	})
	srv := httptest.NewServer(hand)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		srv.Close()
		hand.Close()
		st.Stop()
	})

	signerTLS := &fakeUI{}
	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: signerTLS})
	if err != nil {
		t.Fatalf("host Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	remoteURL, err := st.Approve(conn.SessionID())
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	token := remoteURL[strings.LastIndex(remoteURL, "/")+1:]

	agentCtx, agentCancel := context.WithTimeout(ctx, 5*time.Second)
	defer agentCancel()
	ws, _, err := websocket.Dial(agentCtx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/agent?token="+token, nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close(websocket.StatusNormalClosure, "") })
	pc := proto.NewConn(ws)
	if f, err := pc.ReadFrame(agentCtx); err != nil || f.Type != proto.FrameReady {
		t.Fatalf("agent ready frame = %+v, err %v", f, err)
	}
	return &secureRig{store: st, server: srv, audit: audit, conn: conn, agent: wsPair{ws: ws, pc: pc}, cancel: cancel}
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

func (r *secureRig) sendAgentHello(t *testing.T, pubkey string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"pubkey": pubkey})
	if err := r.agent.pc.WriteFrame(context.Background(), proto.Frame{Type: proto.FrameAgentHello, JSON: raw}); err != nil {
		t.Fatalf("agent-hello: %v", err)
	}
}

// stream adapts the agent WebSocket to the io.ReadWriter SSH expects.
type agentStream struct {
	pc  *proto.Conn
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
		f, err := s.pc.ReadFrame(s.ctx)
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
	if err := s.pc.WriteFrame(s.ctx, proto.Frame{Binary: p}); err != nil {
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

type shellClient struct {
	client *ssh.Client
	sess   *ssh.Session
	in     io.WriteCloser
	reader *bufio.Reader
	seq    uint64
}

func dialShell(t *testing.T, rig *secureRig, signer ssh.Signer) *shellClient {
	t.Helper()
	stream := &agentStream{pc: rig.agent.pc, ctx: context.Background()}
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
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

func (c *shellClient) run(t *testing.T, command string) (string, int) {
	t.Helper()
	c.seq++
	raw, _ := json.Marshal(proto.ShellCommand{Cmd: command, Seq: c.seq})
	if _, err := c.in.Write(append(raw, '\n')); err != nil {
		t.Fatalf("write command: %v", err)
	}
	type result struct {
		out  string
		exit int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		var out strings.Builder
		for {
			line, err := c.reader.ReadString('\n')
			if line != "" {
				if seq, exit, ok := proto.ParseSentinelLine(line); ok && seq == c.seq {
					done <- result{out: out.String(), exit: exit}
					return
				}
				out.WriteString(line)
			}
			if err != nil {
				done <- result{out: out.String(), err: err}
				return
			}
		}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("read shell output for %q: %v (out %q)", command, res.err, res.out)
		}
		return res.out, res.exit
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %q", command)
		return "", -1
	}
}

func startServe(t *testing.T, rig *secureRig, opts Options) chan error {
	t.Helper()
	serveCtx, serveCancel := context.WithCancel(context.Background())
	t.Cleanup(serveCancel)
	errCh := make(chan error, 1)
	go func() {
		errCh <- Serve(serveCtx, rig.conn, opts)
	}()
	return errCh
}

func TestSSHAuthenticationAndShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions; Windows shell is covered on a real machine")
	}
	rig := newSecureRig(t)
	signer, pubkey := newAgentKey(t)
	rig.sendAgentHello(t, pubkey)
	_ = startServe(t, rig, Options{Audit: NewReporter(rig.conn)})

	shell := dialShell(t, rig, signer)
	out, exit := shell.run(t, "echo hello")
	if !strings.Contains(out, "hello") || exit != 0 {
		t.Fatalf("echo hello: out %q exit %d", out, exit)
	}
	out, exit = shell.run(t, "false")
	if exit != 1 || strings.TrimSpace(out) != "" {
		t.Fatalf("false: out %q exit %d", out, exit)
	}
	out, exit = shell.run(t, "cat <<'EOF'\n中文第一行\nsecond line\nEOF")
	if !strings.Contains(out, "中文第一行") || !strings.Contains(out, "second line") || exit != 0 {
		t.Fatalf("heredoc: out %q exit %d", out, exit)
	}
	out, exit = shell.run(t, `echo "a 'b' c"`)
	if !strings.Contains(out, "a 'b' c") || exit != 0 {
		t.Fatalf("quoted: out %q exit %d", out, exit)
	}
	shell.run(t, "cd /tmp")
	out, _ = shell.run(t, "pwd")
	if !strings.Contains(out, "/tmp") {
		t.Fatalf("cwd not preserved: %q", out)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cmds := rig.audit.snapshot()
		if len(cmds) >= 6 {
			found := false
			for _, c := range cmds {
				if strings.Contains(c.Text, "echo hello") && c.Exit == 0 {
					found = true
				}
			}
			if !found {
				t.Fatalf("audit commands lack echo hello: %+v", cmds)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit collector saw %d commands, want at least 6", len(rig.audit.snapshot()))
}

func TestSSHRejectsUnauthorizedKey(t *testing.T) {
	rig := newSecureRig(t)
	_, pubkey := newAgentKey(t)
	rig.sendAgentHello(t, pubkey)
	_ = startServe(t, rig, Options{})

	wrongSigner, _ := newAgentKey(t)
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(wrongSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	stream := &agentStream{pc: rig.agent.pc, ctx: context.Background()}
	if _, _, _, err := ssh.NewClientConn(stream, "quickrelay", cfg); err == nil {
		t.Fatal("SSH handshake succeeded with an unauthorized key")
	}
}

func TestSSHFreshExec(t *testing.T) {
	rig := newSecureRig(t)
	signer, pubkey := newAgentKey(t)
	rig.sendAgentHello(t, pubkey)
	_ = startServe(t, rig, Options{Audit: NewReporter(rig.conn)})

	stream := &agentStream{pc: rig.agent.pc, ctx: context.Background()}
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(stream, "quickrelay", cfg)
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	out, err := sess.Output("echo fresh-exec")
	if err != nil {
		t.Fatalf("fresh exec: %v", err)
	}
	if !strings.Contains(string(out), "fresh-exec") {
		t.Fatalf("fresh exec output = %q", out)
	}
}

func TestSessionTTLCloses(t *testing.T) {
	rig := newSecureRig(t)
	signer, pubkey := newAgentKey(t)
	rig.sendAgentHello(t, pubkey)
	errCh := startServe(t, rig, Options{SessionTTL: 150 * time.Millisecond})

	stream := &agentStream{pc: rig.agent.pc, ctx: context.Background()}
	cfg := &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	if _, _, _, err := ssh.NewClientConn(stream, "quickrelay", cfg); err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	select {
	case <-errCh:
	case <-time.After(3 * time.Second):
		t.Fatal("SSH session did not end after SessionTTL")
	}
}
