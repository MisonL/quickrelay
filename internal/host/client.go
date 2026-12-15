// Package host implements the user-side client: an outbound WebSocket
// registration, the embedded SSH server and the persistent shell backend.
package host

import (
	"context"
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

	"github.com/MisonL/quickrelay/internal/proto"
)

// Version is the build version reported to the relay. Release builds set it
// through -ldflags.
var Version = "dev"

// Config configures a host client.
type Config struct {
	ServerURL string
	UI        UI
}

// New returns a Config with defaults applied.
func NewConfig() Config { return Config{} }

// ErrConnClosed reports that the relay connection ended before approval.
var ErrConnClosed = errors.New("host: connection to relay closed")

// Conn is one live registration against the relay. It carries the pairing
// code, waits for approval and, once paired, exposes the byte stream that
// carries SSH traffic.
type Conn struct {
	ws *websocket.Conn
	pc *proto.Conn
	ui UI

	ctx    context.Context
	cancel context.CancelFunc

	id   string
	code string

	binary   chan []byte
	approved chan struct{}
	done     chan struct{}

	mu     sync.Mutex
	pubkey string
	err    error
	buf    []byte
}

type helloPayload struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
}

type registeredPayload struct {
	Code      string `json:"code"`
	SessionID string `json:"session_id"`
}

type pubkeyPayload struct {
	Pubkey string `json:"pubkey"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// Connect dials <ServerURL>/ws/host, registers the machine and returns the
// live connection. Initial handshake failures are retried three times with
// backoff before an error is returned.
func Connect(ctx context.Context, cfg Config) (*Conn, error) {
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, errors.New("host: server URL is required")
	}
	endpoint, err := wsEndpoint(cfg.ServerURL, "/ws/host")
	if err != nil {
		return nil, err
	}

	var lastErr error
	backoff := 200 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			backoff *= 2
		}
		conn, err := connectOnce(ctx, endpoint, cfg.UI)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("host: register with relay failed after 3 attempts: %w", lastErr)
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

func connectOnce(parent context.Context, endpoint string, ui UI) (*Conn, error) {
	dialCtx, cancelDial := context.WithTimeout(parent, 10*time.Second)
	ws, _, err := websocket.Dial(dialCtx, endpoint, nil)
	cancelDial()
	if err != nil {
		return nil, fmt.Errorf("host: dial relay: %w", err)
	}

	pc := proto.NewConn(ws)
	hostname, _ := os.Hostname()
	hello, _ := json.Marshal(helloPayload{
		Hostname: hostname,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Version:  Version,
	})
	hsCtx, cancelHandshake := context.WithTimeout(parent, 10*time.Second)
	defer cancelHandshake()
	if err := pc.WriteFrame(hsCtx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		ws.Close(websocket.StatusInternalError, "hello write failed")
		return nil, fmt.Errorf("host: send hello: %w", err)
	}
	f, err := pc.ReadFrame(hsCtx)
	if err != nil {
		ws.Close(websocket.StatusInternalError, "registered read failed")
		return nil, fmt.Errorf("host: read registered: %w", err)
	}
	if f.Type != proto.FrameRegistered {
		ws.Close(websocket.StatusProtocolError, "expected registered")
		return nil, fmt.Errorf("host: relay sent %q, want %q", f.Type, proto.FrameRegistered)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil || reg.Code == "" || reg.SessionID == "" {
		ws.Close(websocket.StatusProtocolError, "bad registered payload")
		return nil, fmt.Errorf("host: malformed registered frame: %v", err)
	}

	ctx, cancel := context.WithCancel(parent)
	c := &Conn{
		ws:       ws,
		pc:       pc,
		ui:       ui,
		ctx:      ctx,
		cancel:   cancel,
		id:       reg.SessionID,
		code:     reg.Code,
		binary:   make(chan []byte, 16),
		approved: make(chan struct{}),
		done:     make(chan struct{}),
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

// WaitApproved blocks until an agent is approved and its SSH public key is
// forwarded, then returns that key.
func (c *Conn) WaitApproved(ctx context.Context) (string, error) {
	select {
	case <-c.approved:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.pubkey, nil
	case <-ctx.Done():
		return "", ctx.Err()
	case <-c.done:
		select {
		case <-c.approved:
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.pubkey, nil
		default:
		}
		return "", c.connErr()
	}
}

func (c *Conn) readLoop() {
	defer close(c.done)
	defer c.ws.Close(websocket.StatusNormalClosure, "")
	for {
		f, err := c.pc.ReadFrame(c.ctx)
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
			var pk pubkeyPayload
			if err := json.Unmarshal(f.JSON, &pk); err != nil || pk.Pubkey == "" {
				c.setErr(errors.New("host: malformed agent-pubkey frame"))
				return
			}
			c.mu.Lock()
			c.pubkey = pk.Pubkey
			c.mu.Unlock()
			select {
			case <-c.approved:
			default:
				close(c.approved)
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
	if err := c.pc.WriteFrame(ctx, proto.Frame{Binary: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close tears down the relay connection.
func (c *Conn) Close() {
	c.cancel()
	_ = c.ws.Close(websocket.StatusNormalClosure, "")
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
