package proto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// memoryFrameConn is one end of a duplex in-memory FrameConn pair. Frames
// written on one end are read on the other, preserving control/binary type.
type memoryFrameConn struct {
	in       chan Frame
	out      chan Frame
	once     sync.Once
	closed   chan struct{}
	closeErr error
}

func newMemoryPair() (*memoryFrameConn, *memoryFrameConn) {
	aToB := make(chan Frame, 32)
	bToA := make(chan Frame, 32)
	a := &memoryFrameConn{in: bToA, out: aToB, closed: make(chan struct{})}
	b := &memoryFrameConn{in: aToB, out: bToA, closed: make(chan struct{})}
	return a, b
}

func (c *memoryFrameConn) ReadFrame(ctx context.Context) (Frame, error) {
	select {
	case f, ok := <-c.in:
		if !ok {
			return Frame{}, context.Canceled
		}
		return f, nil
	case <-c.closed:
		return Frame{}, context.Canceled
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

func (c *memoryFrameConn) WriteFrame(ctx context.Context, f Frame) error {
	if f.Binary != nil {
		f.Binary = append([]byte(nil), f.Binary...)
	}
	select {
	case c.out <- f:
		return nil
	case <-c.closed:
		return context.Canceled
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *memoryFrameConn) Close(reason string) error {
	c.once.Do(func() {
		close(c.closed)
		close(c.out)
	})
	return nil
}

// TestSSHOverDispatchStreams runs a real SSH handshake through the public
// Dispatch.Stream net.Conn on both ends.
func TestSSHOverDispatchStreams(t *testing.T) {
	a, b := newMemoryPair()
	dClient := NewDispatch(a)
	dServer := NewDispatch(b)
	t.Cleanup(func() {
		_ = dClient.Close()
		_ = dServer.Close()
	})

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	if _, err := ssh.NewPublicKey(pub); err != nil {
		t.Fatalf("host public: %v", err)
	}

	serverErr := make(chan error, 1)
	go func() {
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(hostSigner)
		conn, chans, reqs, err := ssh.NewServerConn(dServer.Stream(), cfg)
		if err != nil {
			serverErr <- err
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for range chans {
			}
		}()
		serverErr <- conn.Close()
	}()

	clientCfg := &ssh.ClientConfig{
		User:            "probe",
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		Timeout:         5 * time.Second,
	}
	client, chans, reqs, err := ssh.NewClientConn(dClient.Stream(), "quickrelay", clientCfg)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	_ = client.Close()
	select {
	case <-serverErr:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not return after client close")
	}
}

// TestInboundBinaryFrameLimit proves the 1 MiB protocol ceiling is applied
// by the WebSocket layer before the oversized message can be buffered.
func TestInboundBinaryFrameLimit(t *testing.T) {
	oversized := make([]byte, MaxBinaryFrame+1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ws.Write(ctx, websocket.MessageBinary, oversized)
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	if _, err := NewFrameConn(ws).ReadFrame(ctx); err == nil {
		t.Fatal("ReadFrame accepted an inbound frame above the 1 MiB ceiling")
	}
}
