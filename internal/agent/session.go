package agent

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/proto"
)

// ErrInvalidRemoteLink reports a remote link that is not a QuickRelay link.
var ErrInvalidRemoteLink = errors.New("agent: invalid remote link")

// ErrTokenRejected reports a link the relay refused (used, expired or forged).
var ErrTokenRejected = errors.New("agent: remote link rejected by relay")

// Session is one connected operator session: an SSH client over the relay
// bridge plus the persistent shell channel it drives.
type Session struct {
	ws     *websocket.Conn
	stream *wsStream
	client *ssh.Client
	sftp   *sftp.Client
	shell  *ssh.Session

	stdin  io.WriteCloser
	stdout *bufio.Reader

	// Stderr receives the persistent shell's stderr stream.
	Stderr io.Writer
	// Fresh makes every exec use a one-shot process instead of the
	// persistent shell.
	Fresh bool

	mu     sync.Mutex
	seq    uint64
	closed sync.Once
}

type readyPayload struct {
	SessionID string `json:"session_id"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// Connect redeems the remote link token, announces a fresh ephemeral public
// key and starts the SSH client handshake over the relayed byte stream.
func Connect(ctx context.Context, remoteURL string) (*Session, error) {
	endpoint, err := parseRemoteLink(remoteURL)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, 10*time.Second)
	ws, _, err := websocket.Dial(dialCtx, endpoint, nil)
	cancelDial()
	if err != nil {
		return nil, fmt.Errorf("agent: dial relay: %w", err)
	}
	pc := proto.NewConn(ws)

	hsCtx, cancelHS := context.WithTimeout(ctx, 10*time.Second)
	defer cancelHS()
	f, err := pc.ReadFrame(hsCtx)
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "ready read failed")
		return nil, fmt.Errorf("agent: read ready: %w", err)
	}
	if f.Type == proto.FrameClose {
		var cp closePayload
		_ = json.Unmarshal(f.JSON, &cp)
		_ = ws.Close(websocket.StatusNormalClosure, "")
		return nil, fmt.Errorf("%w: %s", ErrTokenRejected, cp.Reason)
	}
	if f.Type != proto.FrameReady {
		_ = ws.Close(websocket.StatusProtocolError, "unexpected frame")
		return nil, fmt.Errorf("agent: relay sent %q, want %q", f.Type, proto.FrameReady)
	}

	signer, authKey, err := newEphemeralKey()
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "key generation failed")
		return nil, err
	}
	hello, _ := json.Marshal(map[string]string{"pubkey": authKey})
	if err := pc.WriteFrame(hsCtx, proto.Frame{Type: proto.FrameAgentHello, JSON: hello}); err != nil {
		_ = ws.Close(websocket.StatusInternalError, "agent-hello write failed")
		return nil, fmt.Errorf("agent: send agent-hello: %w", err)
	}

	stream := &wsStream{pc: pc, ws: ws, ctx: ctx}
	sshCfg := &ssh.ClientConfig{
		User:            "quickrelay-agent",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(stream, "quickrelay", sshCfg)
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "ssh handshake failed")
		return nil, fmt.Errorf("agent: ssh handshake: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("agent: start sftp subsystem: %w", err)
	}

	shell, err := client.NewSession()
	if err != nil {
		sftpClient.Close()
		client.Close()
		return nil, fmt.Errorf("agent: open shell session: %w", err)
	}
	stdin, err := shell.StdinPipe()
	if err != nil {
		shell.Close()
		sftpClient.Close()
		client.Close()
		return nil, fmt.Errorf("agent: shell stdin: %w", err)
	}
	stdoutPipe, err := shell.StdoutPipe()
	if err != nil {
		shell.Close()
		sftpClient.Close()
		client.Close()
		return nil, fmt.Errorf("agent: shell stdout: %w", err)
	}
	stderrPipe, err := shell.StderrPipe()
	if err != nil {
		shell.Close()
		sftpClient.Close()
		client.Close()
		return nil, fmt.Errorf("agent: shell stderr: %w", err)
	}
	if err := shell.Shell(); err != nil {
		shell.Close()
		sftpClient.Close()
		client.Close()
		return nil, fmt.Errorf("agent: request shell: %w", err)
	}

	sess := &Session{
		ws:     ws,
		stream: stream,
		client: client,
		sftp:   sftpClient,
		shell:  shell,
		stdin:  stdin,
		stdout: bufio.NewReader(stdoutPipe),
		Stderr: os.Stderr,
	}
	go sess.pumpStderr(stderrPipe)
	return sess, nil
}

func newEphemeralKey() (ssh.Signer, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("agent: generate key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("agent: key signer: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", fmt.Errorf("agent: public key: %w", err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), nil
}

// parseRemoteLink turns <base>/r/<token> into the relay's /ws/agent
// WebSocket endpoint, preserving base paths for reverse-proxy deployments.
func parseRemoteLink(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRemoteLink, err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidRemoteLink, u.Scheme)
	}
	idx := strings.LastIndex(u.Path, "/r/")
	if idx < 0 {
		return "", fmt.Errorf("%w: missing /r/ segment", ErrInvalidRemoteLink)
	}
	token := strings.Trim(u.Path[idx+len("/r/"):], "/")
	if token == "" || strings.Contains(token, "/") {
		return "", fmt.Errorf("%w: missing token", ErrInvalidRemoteLink)
	}
	basePath := strings.TrimRight(u.Path[:idx], "/")
	u.Path = basePath + "/ws/agent"
	u.RawQuery = "token=" + url.QueryEscape(token)
	return u.String(), nil
}

func (s *Session) pumpStderr(r io.Reader) {
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if s.Stderr != nil {
				_, _ = s.Stderr.Write(buf[:n])
			}
		}
		if err != nil {
			return
		}
	}
}

// Exec runs one command on the persistent shell and copies its stdout to
// out, stopping at the sentinel line. It returns the real exit code.
func (s *Session) Exec(command string, out io.Writer) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	seq := s.seq
	raw, err := json.Marshal(proto.ShellCommand{Cmd: command, Seq: seq})
	if err != nil {
		return -1, err
	}
	if _, err := s.stdin.Write(append(raw, '\n')); err != nil {
		return -1, fmt.Errorf("agent: write command: %w", err)
	}
	for {
		line, err := s.stdout.ReadString('\n')
		if len(line) > 0 {
			if gotSeq, exit, ok := proto.ParseSentinelLine(line); ok && gotSeq == seq {
				return exit, nil
			}
			if _, werr := io.WriteString(out, line); werr != nil {
				return -1, werr
			}
		}
		if err != nil {
			return -1, fmt.Errorf("agent: read command output: %w", err)
		}
	}
}

// ExecFresh runs one command in a one-shot process and returns its exit code.
func (s *Session) ExecFresh(command string, out, errOut io.Writer) (int, error) {
	shell, err := s.client.NewSession()
	if err != nil {
		return -1, fmt.Errorf("agent: open exec session: %w", err)
	}
	defer shell.Close()
	shell.Stdout = out
	shell.Stderr = errOut
	err = shell.Run(command)
	if err == nil {
		return 0, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus(), nil
	}
	return -1, fmt.Errorf("agent: exec %q: %w", command, err)
}

// Push uploads one file to the host.
func (s *Session) Push(local, remote string, force bool) error {
	return PushWithOptions(s.sftp, local, remote, TransferOptions{Force: force})
}

// Pull downloads one file from the host.
func (s *Session) Pull(remote, local string, force bool) error {
	return PullWithOptions(s.sftp, remote, local, TransferOptions{Force: force})
}

// Close tears down the SSH client, sftp client and relay connection.
func (s *Session) Close() {
	s.closed.Do(func() {
		if s.shell != nil {
			_ = s.shell.Close()
		}
		if s.sftp != nil {
			_ = s.sftp.Close()
		}
		if s.client != nil {
			_ = s.client.Close()
		}
		if s.ws != nil {
			_ = s.ws.Close(websocket.StatusNormalClosure, "")
		}
	})
}

// wsStream adapts the relayed WebSocket binary frames to a net.Conn that the
// SSH client can handshake over. Control frames are consumed here.
type wsStream struct {
	pc  *proto.Conn
	ws  *websocket.Conn
	ctx context.Context
	buf []byte
}

func (s *wsStream) Read(p []byte) (int, error) {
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
		switch f.Type {
		case proto.FrameData:
			s.buf = f.Binary
		case proto.FrameClose:
			var cp closePayload
			_ = json.Unmarshal(f.JSON, &cp)
			return 0, fmt.Errorf("agent: session closed: %s", cp.Reason)
		}
	}
}

func (s *wsStream) Write(p []byte) (int, error) {
	if err := s.pc.WriteFrame(s.ctx, proto.Frame{Binary: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *wsStream) Close() error                       { return s.ws.Close(websocket.StatusNormalClosure, "") }
func (s *wsStream) LocalAddr() net.Addr                { return wsAddr{} }
func (s *wsStream) RemoteAddr() net.Addr               { return wsAddr{} }
func (s *wsStream) SetDeadline(t time.Time) error      { return nil }
func (s *wsStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *wsStream) SetWriteDeadline(t time.Time) error { return nil }

type wsAddr struct{}

func (wsAddr) Network() string { return "websocket" }
func (wsAddr) String() string  { return "quickrelay" }
