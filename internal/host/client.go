// Package host implements the user-side client: host-key generation, the
// wake-budgeted relay registration, the embedded SSH server and the
// persistent shell backend with two-phase auditing.
package host

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/proto"
)

// DefaultServerURL is baked at build time through -ldflags. Release builds
// always carry the deployed relay URL; a --server flag only overrides it for
// debugging.
var DefaultServerURL string

// Version is the build version reported to the relay.
var Version = "dev"

// Config configures a host client.
type Config struct {
	// ServerURL overrides the baked DefaultServerURL (debugging only).
	ServerURL string
	UI        UI
	// WakeBudget bounds the initial registration retries, covering PaaS cold
	// starts. Zero selects 90s.
	WakeBudget time.Duration
}

// ErrConnClosed reports that the relay connection ended before approval.
var ErrConnClosed = errors.New("host: connection to relay closed")

// Approval is what the relay forwards once an agent is admitted.
type Approval struct {
	Pubkey   string
	Deadline time.Time
}

// Conn is one live registration against the relay. It carries the pairing
// code, the temporary SSH host key and, once paired, the byte stream that
// carries SSH traffic.
type Conn struct {
	fc proto.FrameConn
	ui UI

	ctx    context.Context
	cancel context.CancelFunc

	id         string
	code       string
	signer     ssh.Signer
	hostPubkey string

	binary    chan []byte
	acks      chan uint64
	approved  chan struct{}
	done      chan struct{}
	auditSeen chan string

	mu        sync.Mutex
	approval  Approval
	err       error
	auditFail bool
	buf       []byte
}

type helloPayload struct {
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Version    string `json:"version"`
	HostPubkey string `json:"host_pubkey"`
}

type registeredPayload struct {
	Code      string `json:"code"`
	SessionID string `json:"session_id"`
}

type approvalPayload struct {
	Pubkey   string `json:"pubkey"`
	Deadline string `json:"deadline"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// Connect dials the relay, registers the machine and waits up to the wake
// budget for the server to answer. It returns once the pairing code is shown.
func Connect(ctx context.Context, cfg Config) (*Conn, error) {
	server := strings.TrimSpace(cfg.ServerURL)
	if server == "" {
		server = strings.TrimSpace(DefaultServerURL)
	}
	if server == "" {
		return nil, errors.New("host: build has no server URL; rebuild with --server-url or pass --server")
	}
	endpoint, err := wsEndpoint(server, "/ws/host")
	if err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("host: generate host key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("host: host key signer: %w", err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, fmt.Errorf("host: host public key: %w", err)
	}
	hostPubkey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))

	budget := cfg.WakeBudget
	if budget <= 0 {
		budget = 90 * time.Second
	}
	deadline := time.Now().Add(budget)
	backoff := 500 * time.Millisecond
	attempt := 0
	var lastErr error
	for {
		attempt++
		conn, err := connectOnce(ctx, endpoint, cfg.UI, signer, hostPubkey)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().Add(backoff).After(deadline) {
			return nil, fmt.Errorf("host: 服务端在 %s 内未唤醒（已重试 %d 次）: %w", budget, attempt, lastErr)
		}
		if cfg.UI != nil {
			cfg.UI.ShowStatus(fmt.Sprintf("服务端唤醒中(第 %d 次尝试)", attempt+1))
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func wsEndpoint(serverURL, path string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", fmt.Errorf("host: parse server URL: %w", err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("host: unsupported server URL scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}

func connectOnce(parent context.Context, endpoint string, ui UI, signer ssh.Signer, hostPubkey string) (*Conn, error) {
	dialCtx, cancelDial := context.WithTimeout(parent, 10*time.Second)
	ws, _, err := websocket.Dial(dialCtx, endpoint, nil)
	cancelDial()
	if err != nil {
		return nil, fmt.Errorf("host: dial relay: %w", err)
	}
	fc := proto.NewFrameConn(ws)

	hostname, _ := os.Hostname()
	hello, _ := json.Marshal(helloPayload{
		Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Version: Version, HostPubkey: hostPubkey,
	})
	hsCtx, cancelHS := context.WithTimeout(parent, 10*time.Second)
	defer cancelHS()
	if err := fc.WriteFrame(hsCtx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		_ = fc.Close("hello-write-failed")
		return nil, fmt.Errorf("host: send hello: %w", err)
	}
	f, err := fc.ReadFrame(hsCtx)
	if err != nil {
		_ = fc.Close("registered-read-failed")
		return nil, fmt.Errorf("host: read registered: %w", err)
	}
	if f.Type == proto.FrameClose {
		var cp closePayload
		_ = json.Unmarshal(f.JSON, &cp)
		_ = fc.Close("")
		return nil, fmt.Errorf("host: relay refused registration: %s", cp.Reason)
	}
	if f.Type != proto.FrameRegistered {
		return nil, fmt.Errorf("host: relay sent %q, want %q", f.Type, proto.FrameRegistered)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil || reg.Code == "" || reg.SessionID == "" {
		return nil, fmt.Errorf("host: malformed registered frame: %v", err)
	}

	ctx, cancel := context.WithCancel(parent)
	c := &Conn{
		fc:         fc,
		ui:         ui,
		ctx:        ctx,
		cancel:     cancel,
		id:         reg.SessionID,
		code:       reg.Code,
		signer:     signer,
		hostPubkey: hostPubkey,
		binary:     make(chan []byte, 16),
		acks:       make(chan uint64, 64),
		approved:   make(chan struct{}),
		done:       make(chan struct{}),
		auditSeen:  make(chan string, 1),
	}
	if ui != nil {
		ui.Show(reg.Code)
	}
	go c.readLoop()
	return c, nil
}

// Code returns the pairing code shown to the user.
func (c *Conn) Code() string { return c.code }

// SessionID returns the relay-side session identifier.
func (c *Conn) SessionID() string { return c.id }

// HostKey returns the temporary SSH host key bound into the session.
func (c *Conn) HostKey() ssh.Signer { return c.signer }

// HostPubkey returns the authorized_keys form of the host key.
func (c *Conn) HostPubkey() string { return c.hostPubkey }

// WaitApproved blocks until the relay forwards the approved agent key and
// the session deadline, then returns them.
func (c *Conn) WaitApproved(ctx context.Context) (Approval, error) {
	select {
	case <-c.approved:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.approval, nil
	case <-ctx.Done():
		return Approval{}, ctx.Err()
	case <-c.done:
		select {
		case <-c.approved:
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.approval, nil
		default:
		}
		return Approval{}, c.connErr()
	}
}

func (c *Conn) readLoop() {
	defer close(c.done)
	defer c.fc.Close("")
	for {
		f, err := c.fc.ReadFrame(c.ctx)
		if err != nil {
			if c.ctx.Err() != nil {
				c.setErr(c.ctx.Err())
			} else {
				c.setErr(fmt.Errorf("host: relay connection lost: %w", err))
			}
			return
		}
		switch f.Type {
		case proto.FrameData:
			select {
			case c.binary <- f.Binary:
			case <-c.ctx.Done():
				return
			}
		case proto.FrameAgentPubkey:
			var ap approvalPayload
			if err := json.Unmarshal(f.JSON, &ap); err != nil || ap.Pubkey == "" {
				c.setErr(errors.New("host: malformed agent-pubkey frame"))
				return
			}
			deadline, _ := time.Parse(time.RFC3339, ap.Deadline)
			c.mu.Lock()
			c.approval = Approval{Pubkey: ap.Pubkey, Deadline: deadline}
			c.mu.Unlock()
			select {
			case <-c.approved:
			default:
				close(c.approved)
			}
		case proto.FrameAck:
			var ack ackPayload
			if err := json.Unmarshal(f.JSON, &ack); err == nil {
				select {
				case c.acks <- ack.ID:
				default:
				}
			}
		case proto.FrameCmdError:
			var cp closePayload
			_ = json.Unmarshal(f.JSON, &cp)
			c.mu.Lock()
			c.auditFail = true
			c.mu.Unlock()
			select {
			case c.auditSeen <- cp.Reason:
			default:
			}
		case proto.FrameClose:
			var cp closePayload
			_ = json.Unmarshal(f.JSON, &cp)
			c.setErr(fmt.Errorf("host: relay closed the session: %s", cp.Reason))
			return
		}
	}
}

func (c *Conn) setErr(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
}

func (c *Conn) connErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return ErrConnClosed
}

// Read implements io.Reader over binary frames once the session is paired.
func (c *Conn) Read(p []byte) (int, error) {
	for {
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			return n, nil
		}
		select {
		case b := <-c.binary:
			c.buf = b
		case <-c.ctx.Done():
			return 0, c.connErr()
		case <-c.done:
			select {
			case b := <-c.binary:
				c.buf = b
			default:
				return 0, c.connErr()
			}
		}
	}
}

// Write implements io.Writer by sending one binary frame per write.
func (c *Conn) Write(p []byte) (int, error) {
	ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	if err := c.fc.WriteFrame(ctx, proto.Frame{Binary: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

// FrameConn exposes the control channel for the audit client.
func (c *Conn) FrameConn() proto.FrameConn { return c.fc }

// Acks exposes relay acknowledgements for the audit gate.
func (c *Conn) Acks() <-chan uint64 { return c.acks }

// Err returns the reason the relay connection ended, or nil while it is
// still alive.
func (c *Conn) Err() error {
	select {
	case <-c.done:
		return c.connErr()
	default:
		return nil
	}
}

// AuditSeen reports a cmd-error control frame from the relay. The audit gate
// uses it to pause command execution after the relay fails to persist a
// start record.
func (c *Conn) AuditSeen() <-chan string { return c.auditSeen }

// AuditFailed reports whether the relay has refused a start record.
func (c *Conn) AuditFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.auditFail
}

// Close tears down the relay connection.
func (c *Conn) Close() {
	c.cancel()
	_ = c.fc.Close("host-exit")
}

func (c *Conn) readerRunning() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

var _ io.ReadWriter = (*Conn)(nil)

// Run connects with the wake budget, waits for approval and serves the
// session until it ends. It is the entry point the host command uses.
func Run(ctx context.Context, cfg Config, opts Options) error {
	conn, err := Connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	return Serve(ctx, conn, opts)
}
