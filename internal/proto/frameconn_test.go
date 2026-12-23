package proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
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
		// Do not close the transport as soon as NewServerConn returns: the
		// client's handshake (its userauth write and the server's response)
		// may still be in flight, and tearing the connection down underneath
		// it surfaces as "handshake failed: context canceled". The channel
		// stream ends when the client closes the connection, so wait for it
		// and then close the server side.
		for range chans {
		}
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

// TestInboundExactlyMaxBinaryFrameAccepted pins the boundary: a message of
// exactly MaxBinaryFrame bytes is valid, while the default coder/websocket
// limit (32 KiB) would have rejected it.
func TestInboundExactlyMaxBinaryFrameAccepted(t *testing.T) {
	payload := make([]byte, MaxBinaryFrame)
	for i := range payload {
		payload[i] = byte(i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = ws.Write(ctx, websocket.MessageBinary, payload)
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	f, err := NewFrameConn(ws).ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame rejected an exactly 1 MiB frame: %v", err)
	}
	if len(f.Binary) != MaxBinaryFrame {
		t.Fatalf("frame length = %d, want %d", len(f.Binary), MaxBinaryFrame)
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

// TestStreamFragmentationOverWebSocket writes 2.5 MiB through a real
// WebSocket and checks that the receiver reassembles the exact bytes while
// the sender splits the write into three bounded binary frames.
func TestStreamFragmentationOverWebSocket(t *testing.T) {
	payload := make([]byte, 2*MaxBinaryFrame+MaxBinaryFrame/2)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	frames := make(chan int, 1)
	errs := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		var count int
		fc := &countWrites{FrameConn: NewFrameConn(ws), n: &count}
		d := NewDispatch(fc)
		defer d.Close()
		// Wait until the client asks for the payload, then write it.
		time.Sleep(20 * time.Millisecond)
		if _, err := d.Stream().Write(payload); err != nil {
			errs <- err
			frames <- count
			return
		}
		frames <- count
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	d := NewDispatch(NewFrameConn(ws))
	defer d.Close()

	got := make([]byte, 0, len(payload))
	buf := make([]byte, 128*1024)
	for len(got) < len(payload) {
		n, err := d.Stream().Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("read after %d bytes: %v", len(got), err)
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled %d bytes, payload differs", len(got))
	}
	// Bounded receive (item 202): by the time the client reassembled the
	// payload the handler has normally already sent its count into the
	// buffered channel, but nothing guarantees it - a handler stuck anywhere
	// between the last write and the send would block the test forever.
	select {
	case n := <-frames:
		if n != 3 {
			t.Fatalf("2.5 MiB write produced %d binary frames, want 3", n)
		}
	case <-time.After(asyncGrace):
		t.Fatal("the server handler never reported its frame count")
	}
	select {
	case err := <-errs:
		t.Fatalf("server write: %v", err)
	default:
	}
}

type countWrites struct {
	FrameConn
	n *int
}

func (c *countWrites) WriteFrame(ctx context.Context, f Frame) error {
	if f.Binary != nil {
		*c.n++
	}
	return c.FrameConn.WriteFrame(ctx, f)
}

// scriptedFrameConn replays a fixed script of frames and then ends the
// session. Its last ReadFrame blocks until the test opens release, so a test
// can first queue stream frames whose writer has finished and then end the
// connection while the SSH-facing reader has not drained anything yet.
type scriptedFrameConn struct {
	frames  []Frame
	endErr  error
	release chan struct{}
	waiting chan struct{}
	once    sync.Once
	done    chan struct{}
	mu      sync.Mutex
	idx     int
	ended   bool
}

func newScriptedFrameConn(frames []Frame, endErr error) *scriptedFrameConn {
	return &scriptedFrameConn{
		frames:  frames,
		endErr:  endErr,
		release: make(chan struct{}),
		waiting: make(chan struct{}),
		done:    make(chan struct{}),
	}
}

func (c *scriptedFrameConn) ReadFrame(ctx context.Context) (Frame, error) {
	c.mu.Lock()
	if c.idx < len(c.frames) {
		f := c.frames[c.idx]
		c.idx++
		c.mu.Unlock()
		return f, nil
	}
	c.mu.Unlock()
	c.once.Do(func() { close(c.waiting) })
	select {
	case <-c.release:
		c.mu.Lock()
		c.ended = true
		c.mu.Unlock()
		return Frame{}, c.endErr
	case <-c.done:
		return Frame{}, context.Canceled
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

func (c *scriptedFrameConn) WriteFrame(ctx context.Context, f Frame) error {
	return nil
}

func (c *scriptedFrameConn) Close(reason string) error {
	c.mu.Lock()
	ended := c.ended
	c.mu.Unlock()
	if ended {
		return nil
	}
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	return nil
}

// awaitingFrames reports when every scripted frame has been handed to the
// Dispatch read loop, which means all of them are queued for the stream
// consumer already.
func (c *scriptedFrameConn) awaitingFrames() <-chan struct{} { return c.waiting }

func (c *scriptedFrameConn) end() { close(c.release) }

// TestStreamDeliversQueuedFramesBeforeEnd pins the stream contract: frames
// the transport delivered before the connection ended must reach the reader
// even when the Dispatch finishes first. Dropping them would truncate an SSH
// stream whose peer closed right after its last write.
func TestStreamDeliversQueuedFramesBeforeEnd(t *testing.T) {
	for i := 0; i < 16; i++ {
		for _, variant := range []struct {
			name       string
			frames     []Frame
			inboundEnd bool
			endErr     error
			wantErr    error
		}{
			{
				// The transport dies right after the last queued frame.
				name:    "transport error",
				frames:  queuedDataFrames(i),
				endErr:  io.ErrUnexpectedEOF,
				wantErr: io.ErrUnexpectedEOF,
			},
			{
				// The peer sends its close frame right after the last
				// queued frame; the read loop ends the session on it.
				name:       "peer close frame",
				frames:     append(queuedDataFrames(i), Frame{Type: FrameClose}),
				inboundEnd: true,
				wantErr:    io.EOF,
			},
		} {
			t.Run(variant.name, func(t *testing.T) {
				payload := concatBinary(variant.frames)
				fc := newScriptedFrameConn(variant.frames, variant.endErr)
				d := NewDispatch(fc)
				defer d.Close()
				if !variant.inboundEnd {
					awaitWithin(t, "the scripted frames reaching the dispatch read loop", fc.awaitingFrames())
					fc.end()
				}
				select {
				case <-d.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("dispatch did not end")
				}

				got := make([]byte, 0, len(payload))
				buf := make([]byte, 4096)
				for len(got) < len(payload) {
					n, err := d.Stream().Read(buf)
					got = append(got, buf[:n]...)
					if err != nil {
						t.Fatalf("read stopped after %d of %d queued bytes: %v", len(got), len(payload), err)
					}
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("queued bytes differ: got %d bytes", len(got))
				}
				// The queued bytes are followed by the terminal error, not
				// by a hang.
				if n, err := d.Stream().Read(buf); n != 0 || !errors.Is(err, variant.wantErr) {
					t.Fatalf("read after drain = (%d, %v), want terminal %v", n, err, variant.wantErr)
				}
			})
		}
	}
}

// queuedDataFrames builds three small binary frames with deterministic,
// per-iteration distinct content.
func queuedDataFrames(iter int) []Frame {
	frames := make([]Frame, 3)
	for i := range frames {
		payload := make([]byte, 64)
		for j := range payload {
			payload[j] = byte(iter*31 + i*7 + j)
		}
		frames[i] = Frame{Type: FrameData, Binary: payload}
	}
	return frames
}

func concatBinary(frames []Frame) []byte {
	var out []byte
	for _, f := range frames {
		out = append(out, f.Binary...)
	}
	return out
}
