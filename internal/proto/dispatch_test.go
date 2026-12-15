package proto

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// channelFC is a controllable FrameConn for dispatch tests.
type channelFC struct {
	in     chan Frame
	writes chan Frame
	closed chan struct{}
	once   sync.Once

	mu         sync.Mutex
	blockWrite bool
}

func newChannelFC() *channelFC {
	return &channelFC{
		in:     make(chan Frame, 16),
		writes: make(chan Frame, 16),
		closed: make(chan struct{}),
	}
}

func (f *channelFC) ReadFrame(ctx context.Context) (Frame, error) {
	select {
	case fr, ok := <-f.in:
		if !ok {
			return Frame{}, io.EOF
		}
		return fr, nil
	case <-f.closed:
		return Frame{}, io.EOF
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

func (f *channelFC) WriteFrame(ctx context.Context, fr Frame) error {
	f.mu.Lock()
	block := f.blockWrite
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	select {
	case f.writes <- fr:
		return nil
	case <-f.closed:
		return io.EOF
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *channelFC) Close(reason string) error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *channelFC) setBlockWrite(block bool) {
	f.mu.Lock()
	f.blockWrite = block
	f.mu.Unlock()
}

func readWithin(t *testing.T, conn net.Conn, n int, timeout time.Duration) ([]byte, error) {
	t.Helper()
	type result struct {
		buf []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, n)
		read, err := conn.Read(buf)
		ch <- result{buf[:read], err}
	}()
	select {
	case res := <-ch:
		return res.buf, res.err
	case <-time.After(timeout):
		t.Fatal("Read did not return")
		return nil, nil
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestDispatchRoutesInterleavedFrames(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	// A read that blocks before any binary frame arrives must not stop the
	// control queue from being serviced.
	readDone := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 3)
		n, _ := d.Stream().Read(buf)
		readDone <- buf[:n]
	}()

	fc.in <- Frame{Type: FrameData, Binary: []byte("abc")}
	fc.in <- Frame{Type: FramePing}

	select {
	case got := <-readDone:
		if string(got) != "abc" {
			t.Fatalf("stream read = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream read blocked although a binary frame arrived")
	}
	select {
	case f := <-d.Control():
		if f.Type != FramePing {
			t.Fatalf("control frame = %q, want ping", f.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("control frame was not delivered while the stream was blocked")
	}
	_ = fc.Close("")
	buf, err := readWithin(t, d.Stream(), 1, 2*time.Second)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("stream read after close = %v (n=%d), want io.EOF", err, len(buf))
	}
}

func TestDispatchControlQueueOverflowCloses(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 1, 4)
	defer d.Close()
	fc.in <- Frame{Type: FramePing}
	fc.in <- Frame{Type: FramePing}
	<-d.Done()
	if !errors.Is(d.Err(), errControlOverflow) {
		t.Fatalf("dispatch err = %v, want control overflow", d.Err())
	}
	if _, ok := <-d.Control(); ok {
		// Drain the one frame that fit, then the channel must be closed.
		if _, ok := <-d.Control(); ok {
			t.Fatal("control channel stayed open after overflow")
		}
	}
}

func TestDispatchStreamBackpressureCloses(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 1)
	defer d.Close()
	fc.in <- Frame{Type: FrameData, Binary: []byte("one")}
	fc.in <- Frame{Type: FrameData, Binary: []byte("two")}
	<-d.Done()
	if !errors.Is(d.Err(), errStreamOverflow) {
		t.Fatalf("dispatch err = %v, want stream overflow", d.Err())
	}
}

func TestStreamReadDeadlineAffectsBlockedRead(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = d.Stream().SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	}()
	start := time.Now()
	_, err := d.Stream().Read(make([]byte, 2))
	if !isTimeout(err) {
		t.Fatalf("blocked read with a deadline = %v, want a timeout net.Error", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("deadline took %v to fire", elapsed)
	}

	// Clearing the deadline affects future I/O: a fresh read waits for data.
	_ = d.Stream().SetReadDeadline(time.Time{})
	fc.in <- Frame{Type: FrameData, Binary: []byte("ok")}
	buf, err := readWithin(t, d.Stream(), 2, 2*time.Second)
	if err != nil || string(buf) != "ok" {
		t.Fatalf("read after clearing deadline = %q, %v", buf, err)
	}

	// Setting then clearing a deadline while blocked lets the read continue.
	done := make(chan string, 1)
	go func() {
		b := make([]byte, 2)
		n, _ := d.Stream().Read(b)
		done <- string(b[:n])
	}()
	_ = d.Stream().SetReadDeadline(time.Now().Add(time.Second))
	_ = d.Stream().SetReadDeadline(time.Time{})
	fc.in <- Frame{Type: FrameData, Binary: []byte("go")}
	select {
	case got := <-done:
		if got != "go" {
			t.Fatalf("read after reset = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read blocked after its deadline was cleared")
	}
}

func TestStreamWriteDeadlineAffectsBlockedWrite(t *testing.T) {
	fc := newChannelFC()
	fc.setBlockWrite(true)
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := d.Stream().Write([]byte("blocked"))
		errCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	_ = d.Stream().SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	select {
	case err := <-errCh:
		if !isTimeout(err) {
			t.Fatalf("blocked write with a deadline = %v, want a timeout net.Error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write deadline did not interrupt the blocked write")
	}

	// A future write after clearing the deadline succeeds.
	fc.setBlockWrite(false)
	_ = d.Stream().SetWriteDeadline(time.Time{})
	if _, err := d.Stream().Write([]byte("later")); err != nil {
		t.Fatalf("write after clearing deadline: %v", err)
	}
	select {
	case f := <-fc.writes:
		if string(f.Binary) != "later" {
			t.Fatalf("written frame = %q", f.Binary)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write frame never reached the FrameConn")
	}
}

func TestDispatchCloseIsSymmetric(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	if err := d.Stream().Close(); err != nil {
		t.Fatalf("stream close: %v", err)
	}
	select {
	case <-fc.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch close did not close the underlying FrameConn")
	}
	if _, err := d.Stream().Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after close = %v, want io.EOF", err)
	}
	if _, ok := <-d.Control(); ok {
		t.Fatal("control channel stayed open after close")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestDispatchSendControlPrecedesReady(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	hello := Frame{Type: FrameAgentHello, JSON: []byte(`{"token":"t","pubkey":"k"}`)}
	if err := d.SendControl(context.Background(), hello); err != nil {
		t.Fatalf("SendControl: %v", err)
	}
	select {
	case sent := <-fc.writes:
		if sent.Type != FrameAgentHello {
			t.Fatalf("first written frame = %q, want agent-hello", sent.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("agent-hello was never written")
	}

	// Only after the hello is on the wire may the relay's ready frame be
	// consumed, and it must come from the same Dispatch instance.
	fc.in <- Frame{Type: FrameReady, JSON: []byte(`{"session_id":"s","host_pubkey":"h"}`)}
	ready, err := d.ReadControl(context.Background())
	if err != nil {
		t.Fatalf("ReadControl: %v", err)
	}
	if ready.Type != FrameReady {
		t.Fatalf("control frame = %q, want ready", ready.Type)
	}
}

func TestDispatchStreamByteBudget(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchLimits(context.Background(), fc, 4, 8, 10)
	defer d.Close()
	fc.in <- Frame{Type: FrameData, Binary: []byte("123456")}
	fc.in <- Frame{Type: FrameData, Binary: []byte("abcdef")}
	<-d.Done()
	if !errors.Is(d.Err(), errStreamOverflow) {
		t.Fatalf("dispatch err = %v, want stream overflow after exceeding the byte budget", d.Err())
	}
}

// serialFC detects interleaved writes and can hold the first binary write
// open to observe control-frame serialization.
type serialFC struct {
	in     chan Frame
	writes chan Frame

	mu        sync.Mutex
	active    int
	maxActive int

	blockNext chan struct{}
	started   chan struct{}
}

func newSerialFC() *serialFC {
	return &serialFC{in: make(chan Frame, 4), writes: make(chan Frame, 256), started: make(chan struct{}, 1)}
}

func (f *serialFC) ReadFrame(ctx context.Context) (Frame, error) {
	select {
	case fr := <-f.in:
		return fr, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

func (f *serialFC) WriteFrame(ctx context.Context, fr Frame) error {
	f.mu.Lock()
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	block := f.blockNext
	f.mu.Unlock()

	if block != nil {
		f.mu.Lock()
		f.blockNext = nil
		f.mu.Unlock()
		close(f.started)
		<-block
	}
	time.Sleep(100 * time.Microsecond)
	f.writes <- fr

	f.mu.Lock()
	f.active--
	f.mu.Unlock()
	return nil
}

func (f *serialFC) Close(string) error { return nil }

func TestDispatchSerializesMixedWrites(t *testing.T) {
	fc := newSerialFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	const writers = 50
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := d.Stream().Write([]byte("binary-payload")); err != nil {
				t.Errorf("stream write: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			raw := []byte(`{"k":"v"}`)
			if err := d.SendControl(context.Background(), Frame{Type: FramePing, JSON: raw}); err != nil {
				t.Errorf("send control: %v", err)
			}
		}()
	}
	wg.Wait()
	fc.mu.Lock()
	maxActive := fc.maxActive
	fc.mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("max concurrent writes = %d, want 1", maxActive)
	}
	if got := len(fc.writes); got != writers*2 {
		t.Fatalf("received %d frames, want %d", got, writers*2)
	}
}

func TestSendControlCompletesDuringBlockedStreamWrite(t *testing.T) {
	fc := newSerialFC()
	block := make(chan struct{})
	fc.blockNext = block
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	streamDone := make(chan error, 1)
	go func() {
		_, err := d.Stream().Write([]byte("blocked-binary"))
		streamDone <- err
	}()
	<-fc.started

	controlDone := make(chan error, 1)
	go func() {
		controlDone <- d.SendControl(context.Background(), Frame{Type: FrameAck, JSON: []byte(`{"id":1}`)})
	}()
	select {
	case err := <-controlDone:
		t.Fatalf("SendControl completed (%v) before the blocked stream write released", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(block)
	if err := <-streamDone; err != nil {
		t.Fatalf("stream write: %v", err)
	}
	if err := <-controlDone; err != nil {
		t.Fatalf("SendControl: %v", err)
	}
}
