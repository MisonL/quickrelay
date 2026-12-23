package proto

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// asyncGrace bounds a test-goroutine wait for the dispatch loops' asynchronous
// convergence (Done close, a parked write settling, a producer draining its
// feed). These waits only depend on in-process goroutines, but a product
// regression that never converges used to hang the proto package until the
// go-test global timeout, losing every other case's result (item 202).
const asyncGrace = 2 * time.Second

// awaitWithin fails the case when ch does not close within asyncGrace.
func awaitWithin(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(asyncGrace):
		t.Fatalf("%s did not happen within %s", what, asyncGrace)
	}
}

// awaitErrWithin returns the error ch delivers, failing the case when nothing
// arrives within asyncGrace.
func awaitErrWithin(t *testing.T, what string, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(asyncGrace):
		t.Fatalf("%s did not return within %s", what, asyncGrace)
		return nil
	}
}

// channelFC is a controllable FrameConn for dispatch tests.
type channelFC struct {
	in     chan Frame
	writes chan Frame
	closed chan struct{}
	once   sync.Once

	mu         sync.Mutex
	blockWrite bool
	writeErr   error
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
	writeErr := f.writeErr
	f.mu.Unlock()
	if writeErr != nil {
		return writeErr
	}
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

func (f *channelFC) setWriteErr(err error) {
	f.mu.Lock()
	f.writeErr = err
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

// TestDispatchAnswersPingWithPong pins the heartbeat reply at the protocol
// layer: every inbound ping is answered with a pong, so host and agent (both
// Dispatch users) reply without their own control loop. The ping is still
// delivered to the control queue for consumers that observe it.
func TestDispatchAnswersPingWithPong(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	fc.in <- Frame{Type: FramePing}
	select {
	case got := <-fc.writes:
		if got.Type != FramePong {
			t.Fatalf("reply frame = %q, want %q", got.Type, FramePong)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch did not answer the ping with a pong")
	}
	select {
	case f := <-d.Control():
		if f.Type != FramePing {
			t.Fatalf("control frame = %q, want ping", f.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ping was not delivered to the control queue")
	}
}

// TestDispatchPongWriteFailureCloses pins the failure side of the heartbeat:
// when the pong cannot be written the dispatch ends, so a dead connection is
// closed instead of silently dropping its heartbeat replies.
func TestDispatchPongWriteFailureCloses(t *testing.T) {
	fc := newChannelFC()
	fc.setWriteErr(errors.New("socket write failed"))
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	fc.in <- Frame{Type: FramePing}
	select {
	case <-d.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch stayed open after the pong write failed")
	}
	if err := d.Err(); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("dispatch err = %v, want the write failure", err)
	}
	if got := d.Reason(); got != "write-failed" {
		t.Fatalf("dispatch reason = %q, want write-failed", got)
	}
}

func TestDispatchControlQueueOverflowCloses(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 1, 4)
	defer d.Close()
	fc.in <- Frame{Type: FramePing}
	fc.in <- Frame{Type: FramePing}
	awaitWithin(t, "dispatch close after control queue overflow", d.Done())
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
	awaitWithin(t, "dispatch close after stream backpressure", d.Done())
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

// TestStreamWriteSettlesInFlightFrame pins the write settlement rule: once the
// writer accepted a frame, a session that ends before the caller observes the
// acknowledgement must not turn that frame's successful write into a failure.
// An SSH peer that reads the bytes and closes right after looks exactly like
// this: the host's teardown reaches the agent's Dispatch before the writer
// returns, and the agent's Write used to report io.EOF even though the frame
// had been delivered.
func TestStreamWriteSettlesInFlightFrame(t *testing.T) {
	fc := newDeferredWriteFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	// Unblock a writer that is still held by WriteFrame if the test fails
	// before releasing it, so d.Close does not wait out its writer budget.
	release := func() {
		select {
		case <-fc.release:
		default:
			close(fc.release)
		}
	}
	t.Cleanup(release)

	result := make(chan error, 1)
	go func() {
		_, err := d.Stream().Write([]byte("banner"))
		result <- err
	}()

	select {
	case fr := <-fc.writes:
		if !bytes.Equal(fr.Binary, []byte("banner")) {
			t.Fatalf("written frame = %q, want the banner bytes", fr.Binary)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame write never started")
	}

	// The frame reached the connection; now the peer closes and the session
	// ends before the writer has returned.
	d.finish(io.EOF, "peer-closed")

	// The write must not resolve before the in-flight frame settles: a failure
	// here would be the spurious EOF from the original flake.
	select {
	case err := <-result:
		t.Fatalf("write resolved to %v before the in-flight frame settled", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(fc.release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("write = %v, want success: the frame reached the connection", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not settle after the frame write returned")
	}
}

// TestStreamWriteQueuedAtShutdownSettles covers the other side of the
// settlement rule: a write still queued when the writer stops reports the
// dispatch's terminal error instead of blocking forever.
func TestStreamWriteQueuedAtShutdownSettles(t *testing.T) {
	fc := newDeferredWriteFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	release := func() {
		select {
		case <-fc.release:
		default:
			close(fc.release)
		}
	}
	t.Cleanup(release)

	first := make(chan error, 1)
	go func() {
		_, err := d.Stream().Write([]byte("first"))
		first <- err
	}()
	select {
	case <-fc.writes:
	case <-time.After(2 * time.Second):
		t.Fatal("first frame write never started")
	}

	second := make(chan error, 1)
	go func() {
		_, err := d.Stream().Write([]byte("second"))
		second <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(d.streamWriteQ) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(d.streamWriteQ) == 0 {
		t.Fatal("second frame was not queued behind the held write")
	}

	d.finish(io.EOF, "peer-closed")
	release()

	select {
	case err := <-first:
		if err != nil {
			t.Fatalf("first write = %v, want success: its frame reached the connection", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight write did not settle")
	}
	select {
	case err := <-second:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("queued write = %v, want the dispatch's terminal error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued write was never settled after the writer stopped")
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
	awaitWithin(t, "dispatch close after exceeding the byte budget", d.Done())
	if !errors.Is(d.Err(), errStreamOverflow) {
		t.Fatalf("dispatch err = %v, want stream overflow after exceeding the byte budget", d.Err())
	}
}

// TestDispatchSmallFrameBurstWithinBudget reproduces the 81.4 field failure:
// a command that emits thousands of short lines produces one small binary
// frame per line, and a frame-counted stream queue tears the session down
// while the documented 4 MiB byte budget is nowhere near full. The consumer
// starts after the burst has queued so the test does not depend on bridge
// scheduling luck.
func TestDispatchSmallFrameBurstWithinBudget(t *testing.T) {
	const (
		frames  = 5000
		chunk   = 64
		readLag = 20 * time.Millisecond
	)
	fc := newChannelFC()
	d := newDispatchLimitsWait(context.Background(), fc, 4, DefaultStreamQueue, DefaultStreamBudget, 200*time.Millisecond)
	defer d.Close()

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		payload := make([]byte, chunk)
		for i := 0; i < frames; i++ {
			select {
			case fc.in <- Frame{Type: FrameData, Binary: payload}:
			case <-d.Done():
				return
			}
		}
	}()

	// Let the producer fill the frame queue first: a frame-counted bound of a
	// few dozen frames overflows before this consumer reads a byte.
	time.Sleep(readLag)
	buf := make([]byte, 256)
	got := 0
	for got < frames*chunk {
		n, err := d.Stream().Read(buf)
		got += n
		if err != nil {
			t.Fatalf("read after %d of %d bytes: %v", got, frames*chunk, err)
		}
	}
	awaitWithin(t, "the frame producer draining its feed", writeDone)
	if err := d.Err(); err != nil {
		t.Fatalf("dispatch err = %v, want nil after a burst within the byte budget", err)
	}
	if d.Reason() != "" {
		t.Fatalf("dispatch reason = %q, want empty for a live session", d.Reason())
	}
}

// TestDispatchStreamOverflowReportsReason pins the close reason the relay
// propagates to the audit record and the console; it must name the real
// overflow instead of looking like a peer disconnect.
func TestDispatchStreamOverflowReportsReason(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchLimits(context.Background(), fc, 4, 1, 10)
	defer d.Close()
	fc.in <- Frame{Type: FrameData, Binary: []byte("123456")}
	fc.in <- Frame{Type: FrameData, Binary: []byte("abcdef")}
	awaitWithin(t, "dispatch close with the overflow reason", d.Done())
	if got := d.Reason(); got != CloseReasonStreamBackpressure {
		t.Fatalf("dispatch reason = %q, want %q", got, CloseReasonStreamBackpressure)
	}
}

// deferredWriteFC records each binary frame and holds the write open until the
// test releases it, so a test can end the dispatch while a frame has reached
// the connection but its writer has not returned yet. It ignores the context
// cancel on purpose: the frame is already on the wire, and the dispatch's
// shutdown teardown of the underlying connection is simulated by the test.
type deferredWriteFC struct {
	in      chan Frame
	writes  chan Frame
	release chan struct{}
}

func newDeferredWriteFC() *deferredWriteFC {
	return &deferredWriteFC{
		in:      make(chan Frame),
		writes:  make(chan Frame, 4),
		release: make(chan struct{}),
	}
}

func (f *deferredWriteFC) ReadFrame(ctx context.Context) (Frame, error) {
	select {
	case fr := <-f.in:
		return fr, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

func (f *deferredWriteFC) WriteFrame(ctx context.Context, fr Frame) error {
	f.writes <- fr
	<-f.release
	return nil
}

func (f *deferredWriteFC) Close(string) error { return nil }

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
	// SendControl only queues, so the writer may still be draining.
	deadline := time.Now().Add(2 * time.Second)
	for len(fc.writes) < writers*2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(fc.writes); got != writers*2 {
		t.Fatalf("received %d frames, want %d", got, writers*2)
	}
}

// SendControl must queue and return while a binary frame write is blocked;
// the frame itself is written by the single writer once the stream write
// releases, without interleaving.
func TestSendControlReturnsDuringBlockedStreamWrite(t *testing.T) {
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
	awaitWithin(t, "the blocked binary write reaching the connection", fc.started)

	controlDone := make(chan error, 1)
	go func() {
		controlDone <- d.SendControl(context.Background(), Frame{Type: FrameAck, JSON: []byte(`{"id":1}`)})
	}()
	select {
	case err := <-controlDone:
		if err != nil {
			t.Fatalf("SendControl: %v", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("SendControl did not return while the stream write was blocked")
	}
	close(block)
	if err := awaitErrWithin(t, "the released stream write", streamDone); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(fc.writes) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(fc.writes); got != 2 {
		t.Fatalf("wrote %d frames, want binary + ack", got)
	}
	fc.mu.Lock()
	maxActive := fc.maxActive
	fc.mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("max concurrent writes = %d, want 1", maxActive)
	}
}

func TestSendControlExpiredContextReturnsError(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := d.SendControl(ctx, Frame{Type: FramePing})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("SendControl with an expired context = %v, want context.Canceled", err)
	}
}

func TestSendControlQueueOverflowClosesSession(t *testing.T) {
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
	awaitWithin(t, "the blocked binary write reaching the connection", fc.started)

	var overflow error
	for i := 0; i < DefaultControlSendQueue+DefaultUrgentSendQueue+4; i++ {
		if err := d.SendControl(context.Background(), Frame{Type: FramePing}); err != nil {
			overflow = err
			break
		}
	}
	if !errors.Is(overflow, errControlSendOverflow) {
		t.Fatalf("queue overflow error = %v, want errControlSendOverflow", overflow)
	}
	select {
	case <-d.Done():
	case <-time.After(time.Second):
		t.Fatal("session stayed open after the control send queue overflowed")
	}
	close(block)
	awaitErrWithin(t, "the released stream write", streamDone)
}

func TestUrgentControlJumpsOrdinaryQueue(t *testing.T) {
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
	awaitWithin(t, "the blocked binary write reaching the connection", fc.started)
	if err := d.SendControl(context.Background(), Frame{Type: FramePing}); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	if err := d.SendControl(context.Background(), Frame{Type: FrameAck, JSON: []byte(`{"id":1}`)}); err != nil {
		t.Fatalf("send ack: %v", err)
	}
	close(block)
	if err := awaitErrWithin(t, "the released stream write", streamDone); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(fc.writes) < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.writes) != 3 {
		t.Fatalf("wrote %d frames, want 3", len(fc.writes))
	}
	<-fc.writes // binary
	first := <-fc.writes
	second := <-fc.writes
	if first.Type != FrameAck || second.Type != FramePing {
		t.Fatalf("control order = %q then %q, want ack then ping", first.Type, second.Type)
	}
}

type countingFC struct {
	FrameConn
	frames *atomic.Int32
}

func (c *countingFC) WriteFrame(ctx context.Context, f Frame) error {
	if f.Binary != nil {
		c.frames.Add(1)
	}
	return c.FrameConn.WriteFrame(ctx, f)
}

func TestStreamWriteSplitsAndReassembles(t *testing.T) {
	a, b := newMemoryPair()
	var frames atomic.Int32
	da := NewDispatch(&countingFC{FrameConn: a, frames: &frames})
	db := NewDispatch(b)
	defer da.Close()
	defer db.Close()

	payload := make([]byte, 2*MaxBinaryFrame+MaxBinaryFrame/2)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := da.Stream().Write(payload)
		writeDone <- err
	}()

	got := make([]byte, 0, len(payload))
	buf := make([]byte, 64*1024)
	for len(got) < len(payload) {
		n, err := db.Stream().Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("read after %d bytes: %v", len(got), err)
		}
	}
	if err := awaitErrWithin(t, "the reassembled stream write", writeDone); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled stream differs: got %d bytes", len(got))
	}
	if n := frames.Load(); n != 3 {
		t.Fatalf("2.5 MiB write used %d binary frames, want 3", n)
	}
}

func TestSendControlSyncHonoursContext(t *testing.T) {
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
	awaitWithin(t, "the blocked binary write reaching the connection", fc.started)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := d.SendControlSync(ctx, Frame{Type: FrameAck, JSON: []byte(`{"id":1}`)})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SendControlSync = %v, want context deadline exceeded", err)
	}
	close(block)
	awaitErrWithin(t, "the released stream write", streamDone)
}

// TestSendControlRefusesOversizeFrame covers P2-1's transport guard: an
// oversized control frame is a caller error. It must be reported to the
// caller and leave the session alive, instead of surfacing as a write failure
// that closes the whole connection.
func TestSendControlRefusesOversizeFrame(t *testing.T) {
	fc := newChannelFC()
	d := newDispatchContext(context.Background(), fc, 4, 4)
	defer d.Close()

	big, _ := json.Marshal(map[string]string{"text": strings.Repeat("a", MaxControlFrame)})
	err := d.SendControl(context.Background(), Frame{Type: FrameCmd, JSON: big})
	if !errors.Is(err, ErrControlFrameTooLarge) {
		t.Fatalf("oversize SendControl = %v, want ErrControlFrameTooLarge", err)
	}
	select {
	case <-d.Done():
		t.Fatal("an oversized frame closed the session")
	default:
	}
	// A normal frame still goes through afterwards.
	if err := d.SendControl(context.Background(), Frame{Type: FramePing}); err != nil {
		t.Fatalf("normal SendControl after a refused frame: %v", err)
	}
	select {
	case f := <-fc.writes:
		if f.Type != FramePing {
			t.Fatalf("written frame = %q, want ping", f.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("normal frame never reached the FrameConn")
	}
}
