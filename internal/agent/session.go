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

// ErrHostKeyMismatch reports that the SSH host key does not match the key the
// relay forwarded. The handshake is aborted before any command runs.
var ErrHostKeyMismatch = errors.New("agent: host key does not match the relay-forwarded key")

// Session is one connected operator session: an SSH client over the relay
// bridge plus the persistent shell channel it drives.
type Session struct {
	fc     proto.FrameConn
	stream io.ReadWriteCloser
	client *ssh.Client
	sftp   *sftp.Client
	shell  *ssh.Session

	in     io.WriteCloser
	reader *bufio.Reader

	// Fresh makes every exec use a one-shot process instead of the
	// persistent shell.
	Fresh bool

	mu     sync.Mutex
	seq    uint64
	stop   sync.Once
	cancel context.CancelFunc
}

type readyPayload struct {
	SessionID  string `json:"session_id"`
	HostPubkey string `json:"host_pubkey"`
	Deadline   string `json:"deadline"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// shellResponse mirrors the host's JSON-line reply shape.
type shellResponse struct {
	ID     uint64 `json:"id"`
	Done   bool   `json:"done"`
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit"`
	Error  string `json:"error,omitempty"`
}

// shellRequest is the JSON line sent to the host shell channel.
type shellRequest struct {
	ID    uint64 `json:"id"`
	Cmd   string `json:"cmd"`
	Fresh bool   `json:"fresh,omitempty"`
}

// parseRemoteLink extracts the token from the display link fragment and
// derives the relay's /ws/agent endpoint. Nothing is fetched from the URL.
func parseRemoteLink(raw string) (endpoint, token string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidRemoteLink, err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidRemoteLink, u.Scheme)
	}
	if frag := strings.TrimPrefix(u.Fragment, "token="); u.Fragment != "" {
		if frag != "" && !strings.Contains(frag, "&") {
			token = frag
		}
	}
	if token == "" {
		// Tolerate older /r/<token> links for local debugging.
		idx := strings.LastIndex(u.Path, "/r/")
		if idx >= 0 {
			token = strings.Trim(u.Path[idx+len("/r/"):], "/")
			u.Path = u.Path[:idx]
		}
	}
	if token == "" || strings.Contains(token, "/") {
		return "", "", fmt.Errorf("%w: missing token fragment", ErrInvalidRemoteLink)
	}
	u.Fragment = ""
	u.RawQuery = ""
	u.Path = strings.TrimRight(u.Path, "/") + "/ws/agent"
	return u.String(), token, nil
}

// Connect redeems the remote link token with the first authentication frame
// and starts the SSH client handshake over the relayed byte stream. The host
// key is pinned to the key the relay forwarded.
func Connect(ctx context.Context, remoteURL string) (*Session, error) {
	endpoint, token, err := parseRemoteLink(remoteURL)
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
	fc := proto.NewFrameConn(ws)

	signer, authKey, err := newEphemeralKey()
	if err != nil {
		_ = fc.Close("")
		return nil, err
	}

	hsCtx, cancelHS := context.WithTimeout(ctx, 10*time.Second)
	defer cancelHS()
	hello, _ := json.Marshal(map[string]string{"token": token, "pubkey": authKey})
	if err := fc.WriteFrame(hsCtx, proto.Frame{Type: proto.FrameAgentHello, JSON: hello}); err != nil {
		_ = fc.Close("auth-write-failed")
		return nil, fmt.Errorf("agent: send agent-hello: %w", err)
	}
	f, err := fc.ReadFrame(hsCtx)
	if err != nil {
		_ = fc.Close("")
		return nil, fmt.Errorf("agent: read ready: %w", err)
	}
	if f.Type == proto.FrameClose {
		var cp closePayload
		_ = json.Unmarshal(f.JSON, &cp)
		_ = fc.Close("")
		return nil, fmt.Errorf("%w: %s", ErrTokenRejected, cp.Reason)
	}
	if f.Type != proto.FrameReady {
		_ = fc.Close("unexpected-frame")
		return nil, fmt.Errorf("agent: relay sent %q, want %q", f.Type, proto.FrameReady)
	}
	var ready readyPayload
	if err := json.Unmarshal(f.JSON, &ready); err != nil || ready.HostPubkey == "" {
		_ = fc.Close("bad-ready")
		return nil, fmt.Errorf("agent: ready frame lacks the host public key: %v", err)
	}
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ready.HostPubkey))
	if err != nil {
		_ = fc.Close("bad-host-key")
		return nil, fmt.Errorf("agent: parse host public key: %w", err)
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	stream := streamNetConn{proto.NewBinaryStreamContext(streamCtx, fc)}
	streamOwned := false
	defer func() {
		if !streamOwned {
			streamCancel()
		}
	}()
	sshCfg := &ssh.ClientConfig{
		User: "quickrelay-agent",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if !equalPublicKeys(key, pinned) {
				return ErrHostKeyMismatch
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(stream, "quickrelay", sshCfg)
	if err != nil {
		_ = fc.Close("ssh-handshake-failed")
		if errors.Is(err, ErrHostKeyMismatch) {
			return nil, err
		}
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
	if err := shell.Shell(); err != nil {
		shell.Close()
		sftpClient.Close()
		client.Close()
		return nil, fmt.Errorf("agent: request shell: %w", err)
	}

	streamOwned = true
	return &Session{
		fc:     fc,
		stream: stream,
		client: client,
		sftp:   sftpClient,
		shell:  shell,
		in:     stdin,
		reader: bufio.NewReader(stdoutPipe),
		cancel: streamCancel,
	}, nil
}

// streamNetConn gives the SSH client the net.Conn shape it requires while the
// byte-stream splicing stays in proto.BinaryStream.
type streamNetConn struct {
	io.ReadWriteCloser
}

func (streamNetConn) LocalAddr() net.Addr                { return wsAddr{} }
func (streamNetConn) RemoteAddr() net.Addr               { return wsAddr{} }
func (streamNetConn) SetDeadline(t time.Time) error      { return nil }
func (streamNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (streamNetConn) SetWriteDeadline(t time.Time) error { return nil }

type wsAddr struct{}

func (wsAddr) Network() string { return "websocket" }
func (wsAddr) String() string  { return "quickrelay" }

func equalPublicKeys(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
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

// Exec sends one command request and streams the host's JSON-line responses
// to out until the command reports done. It returns the exit code.
func (s *Session) Exec(command string, fresh bool, out io.Writer) (int, error) {
	s.mu.Lock()
	s.seq++
	id := s.seq
	s.mu.Unlock()
	return s.execWithID(id, command, fresh, out)
}

// execWithID is Exec with a caller-assigned request id, used by the REPL so
// the echoed id matches the request the operator sent.
func (s *Session) execWithID(id uint64, command string, fresh bool, out io.Writer) (int, error) {
	req := shellRequest{ID: id, Cmd: command, Fresh: fresh}
	raw, err := json.Marshal(req)
	if err != nil {
		return -1, err
	}
	if _, err := s.in.Write(append(raw, '\n')); err != nil {
		return -1, fmt.Errorf("agent: write command: %w", err)
	}
	for {
		line, err := s.reader.ReadBytes('\n')
		if len(line) > 0 {
			if _, werr := out.Write(line); werr != nil {
				return -1, werr
			}
			var resp shellResponse
			if json.Unmarshal(line, &resp) == nil {
				if resp.Error != "" {
					return -1, errors.New(resp.Error)
				}
				if resp.Done {
					return resp.Exit, nil
				}
			}
		}
		if err != nil {
			return -1, fmt.Errorf("agent: read command output: %w", err)
		}
	}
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
	s.stop.Do(func() {
		if s.shell != nil {
			_ = s.shell.Close()
		}
		if s.sftp != nil {
			_ = s.sftp.Close()
		}
		if s.cancel != nil {
			s.cancel()
		}
		if s.client != nil {
			_ = s.client.Close()
		}
		if s.stream != nil {
			_ = s.stream.Close()
		}
		if s.fc != nil {
			_ = s.fc.Close("agent-exit")
		}
	})
}
