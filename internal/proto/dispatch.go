package proto

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// DefaultControlQueue bounds the control-frame queue of one Dispatch.
const DefaultControlQueue = 64

// DefaultStreamQueue bounds the buffered binary frames of one Dispatch and
// DefaultStreamBudget bounds their total bytes. A peer that outruns the SSH
// reader hits a bound and the session is torn down instead of silently
// dropping bytes or blocking control frames.
//
// The byte budget is the real stream bound, matching the documented 4 MiB.
// The frame capacity is pointer headroom sized for a burst of a few thousand
// minimum-sized frames, so short command lines are not capped by an arbitrary
// frame count. It exists only to keep the queue allocation bounded; the
// budget is enforced separately.
//
// When the frame capacity fills before the byte budget does, delivery waits
// up to DefaultStreamEnqueueWait for the bridge to drain one slot before
// declaring backpressure. That absorbs scheduling jitter without turning a
// slow SSH consumer into an unbounded queue.
const (
	DefaultStreamQueue       = 4096
	DefaultStreamBudget      = 4 << 20
	DefaultStreamEnqueueWait = 10 * time.Millisecond
)

// Stream close reasons reported by Dispatch.Reason and sent to the peer as
// the wire close reason. Relay no longer disguises these as host-lost or
// agent-lost.
const (
	CloseReasonStreamBackpressure  = "stream-backpressure"
	CloseReasonControlOverflow     = "control-overflow"
	CloseReasonControlSendOverflow = "control-send-overflow"
)

// DefaultControlSendQueue bounds queued outbound control frames.
// DefaultUrgentSendQueue holds close/ack/cmd-error frames that must not sit
// behind ordinary control traffic.
const (
	DefaultControlSendQueue = 64
	DefaultUrgentSendQueue  = 8
	DefaultStreamWriteQueue = 4
)

var (
	errControlOverflow     = fmt.Errorf("proto: control queue overflow")
	errStreamOverflow      = fmt.Errorf("proto: stream backpressure overflow")
	errControlSendOverflow = fmt.Errorf("proto: control send queue overflow")
	// ErrControlFrameTooLarge reports a caller-supplied control frame larger
	// than MaxControlFrame. It is a caller error, not a dead connection, so
	// the frame is refused instead of the session being torn down.
	ErrControlFrameTooLarge = fmt.Errorf("proto: control frame exceeds limit")
)

// Dispatch is the only reader of one FrameConn. It runs a single read loop
// and routes control frames to a bounded queue and binary frames to the
// stream adapter SSH consumes. No other code may call FrameConn.ReadFrame.
type Dispatch struct {
	fc     FrameConn
	ctx    context.Context
	cancel context.CancelFunc
	stream *BinaryStream

	control chan Frame
	binary  chan []byte
	done    chan struct{}
	once    sync.Once

	budget     int
	streamWait time.Duration
	binMu      sync.Mutex
	queued     int

	urgentQ      chan sendReq
	sendQ        chan sendReq
	streamWriteQ chan binaryWrite
	writerDone   chan struct{}

	// sendMu guards channel sends/closes so the reader and the writer can
	// both end the session without a send-on-closed-channel panic.
	sendMu     sync.RWMutex
	sendClosed bool

	mu       sync.Mutex
	err      error
	reason   string
	finished bool
}

type sendReq struct {
	frame  Frame
	urgent bool
	done   chan error
}

type binaryWrite struct {
	frame Frame
	ctx   context.Context
	done  chan error
}

// NewDispatch starts the single reader for fc with the protocol's fixed
// bounds: 64 KiB control frames, 1 MiB binary frames and a 4 MiB stream
// buffer. They are security limits, not deployment knobs.
func NewDispatch(fc FrameConn) *Dispatch {
	return newDispatchLimits(context.Background(), fc, DefaultControlQueue, DefaultStreamQueue, DefaultStreamBudget)
}

func newDispatchContext(parent context.Context, fc FrameConn, controlCap, streamCap int) *Dispatch {
	return newDispatchLimits(parent, fc, controlCap, streamCap, DefaultStreamBudget)
}

// newDispatchLimits is the test-only constructor used to exercise the stream
// budget without allocating 4 MiB. It uses the production enqueue wait.
func newDispatchLimits(parent context.Context, fc FrameConn, controlCap, streamCap, streamBudget int) *Dispatch {
	return newDispatchLimitsWait(parent, fc, controlCap, streamCap, streamBudget, DefaultStreamEnqueueWait)
}

// newDispatchLimitsWait is newDispatchLimits with an explicit deadline for a
// full frame queue, so tests can make the drain race deterministic.
func newDispatchLimitsWait(parent context.Context, fc FrameConn, controlCap, streamCap, streamBudget int, streamWait time.Duration) *Dispatch {
	if controlCap <= 0 {
		controlCap = DefaultControlQueue
	}
	if streamCap <= 0 {
		streamCap = DefaultStreamQueue
	}
	if streamBudget <= 0 {
		streamBudget = DefaultStreamBudget
	}
	if streamWait <= 0 {
		streamWait = DefaultStreamEnqueueWait
	}
	ctx, cancel := context.WithCancel(parent)
	d := &Dispatch{
		fc:           fc,
		ctx:          ctx,
		cancel:       cancel,
		control:      make(chan Frame, controlCap),
		binary:       make(chan []byte, streamCap),
		done:         make(chan struct{}),
		budget:       streamBudget,
		streamWait:   streamWait,
		urgentQ:      make(chan sendReq, DefaultUrgentSendQueue),
		sendQ:        make(chan sendReq, DefaultControlSendQueue),
		streamWriteQ: make(chan binaryWrite, DefaultStreamWriteQueue),
		writerDone:   make(chan struct{}),
	}
	d.stream = &BinaryStream{dispatch: d}
	go d.readLoop()
	go d.writeLoop()
	return d
}

func (d *Dispatch) readLoop() {
	for {
		f, err := d.fc.ReadFrame(d.ctx)
		if err != nil {
			if d.ctx.Err() != nil {
				d.finish(io.EOF, "dispatch-closed")
			} else {
				d.finish(err, "read-failed")
			}
			return
		}
		switch {
		case f.Type == FrameData || f.Binary != nil:
			d.binMu.Lock()
			if d.queued+len(f.Binary) > d.budget {
				d.binMu.Unlock()
				d.finish(errStreamOverflow, CloseReasonStreamBackpressure)
				return
			}
			d.queued += len(f.Binary)
			d.binMu.Unlock()
			if !d.deliverBinary(f.Binary) {
				d.takeQueued(len(f.Binary))
				d.finish(errStreamOverflow, CloseReasonStreamBackpressure)
				return
			}
		case f.Type == FrameClose:
			// Deliver the close frame so the consumer can read the reason,
			// then end the session. A full queue still ends it.
			_ = d.deliverControl(f)
			d.finish(io.EOF, "peer-closed")
			return
		default:
			if !d.deliverControl(f) {
				d.finish(errControlOverflow, CloseReasonControlOverflow)
				return
			}
			if f.Type == FramePing {
				// Heartbeat: answer every ping with a pong from the protocol
				// layer so host, agent and relay all reply without their own
				// control loop, and a half-dead connection is detectable by
				// the sender. The reply takes the normal control path; a full
				// send queue or a failed write ends the session under the same
				// overflow rules as any other control frame.
				if err := d.SendControl(d.ctx, Frame{Type: FramePong}); err != nil {
					return
				}
			}
		}
	}
}

func (d *Dispatch) takeQueued(n int) {
	d.binMu.Lock()
	d.queued -= n
	if d.queued < 0 {
		d.queued = 0
	}
	d.binMu.Unlock()
}

// deliverControl sends one control frame to the bounded queue without
// blocking. It reports false when the session is already closed or the queue
// is full.
func (d *Dispatch) deliverControl(f Frame) bool {
	d.sendMu.RLock()
	defer d.sendMu.RUnlock()
	if d.sendClosed {
		return false
	}
	select {
	case d.control <- f:
		return true
	default:
		return false
	}
}

// deliverBinary hands one binary frame to the stream queue. While the byte
// budget has room, a full frame queue waits briefly for the bridge to drain a
// slot instead of treating a scheduling burst as backpressure. The wait is
// bounded so a genuinely stalled consumer still closes the session. The
// context is canceled by finish before it takes the write lock, so a waiter
// holding the read lock always wakes and releases it.
func (d *Dispatch) deliverBinary(b []byte) bool {
	d.sendMu.RLock()
	defer d.sendMu.RUnlock()
	if d.sendClosed {
		return false
	}
	select {
	case d.binary <- b:
		return true
	default:
	}
	timer := time.NewTimer(d.streamWait)
	defer timer.Stop()
	select {
	case d.binary <- b:
		return true
	case <-d.ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (d *Dispatch) finish(err error, reason string) {
	d.once.Do(func() {
		d.mu.Lock()
		d.err = err
		d.reason = reason
		d.finished = true
		d.mu.Unlock()
		d.cancel()
		d.sendMu.Lock()
		d.sendClosed = true
		close(d.binary)
		close(d.control)
		d.sendMu.Unlock()
		close(d.done)
		// The FrameConn teardown happens after the queues are closed so
		// external Close callers never race a concurrent channel send.
		_ = d.fc.Close(reason)
	})
}

// Reason reports why the session ended, as recorded by finish. It is empty
// until the dispatch finishes; callers use it to report an overflow instead of
// blaming the peer that happened to read or write last.
func (d *Dispatch) Reason() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reason
}

// Control returns the bounded control-frame queue. It is closed when the
// connection ends; Err reports why.
func (d *Dispatch) Control() <-chan Frame { return d.control }

// ReadControl waits for the next control frame, reporting the terminal error
// when the connection ends first.
func (d *Dispatch) ReadControl(ctx context.Context) (Frame, error) {
	select {
	case f, ok := <-d.control:
		if !ok {
			return Frame{}, d.Err()
		}
		return f, nil
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	}
}

// SendControl queues one control frame for the connection's single writer
// and returns as soon as the frame is queued. It never waits for an
// in-flight binary write, so a slow peer cannot block acks or teardown
// close frames. Urgent frames (close, ack, cmd-error) use a separate queue
// the writer drains first. A full queue ends the session instead of
// dropping the frame; an expired context is reported before enqueueing.
func (d *Dispatch) SendControl(ctx context.Context, f Frame) error {
	return d.enqueueControl(ctx, f, nil)
}

// SendControlSync queues a control frame and waits until the writer has
// written it (or failed). Teardown close frames use it so the reason reaches
// the peer before the connection is closed; the wait respects ctx.
func (d *Dispatch) SendControlSync(ctx context.Context, f Frame) error {
	done := make(chan error, 1)
	if err := d.enqueueControl(ctx, f, done); err != nil {
		return err
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-d.ctx.Done():
		return d.Err()
	}
}

func (d *Dispatch) enqueueControl(ctx context.Context, f Frame, done chan error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-d.ctx.Done():
		return d.Err()
	default:
	}
	if err := checkControlFrameSize(f); err != nil {
		return err
	}
	req := sendReq{frame: f, urgent: urgentControl(f), done: done}
	if req.urgent {
		select {
		case d.urgentQ <- req:
			return nil
		default:
		}
		// An urgent frame must not be dropped silently; treat a full
		// urgent queue as a dead peer.
		d.finish(errControlSendOverflow, CloseReasonControlSendOverflow)
		return errControlSendOverflow
	}
	select {
	case d.sendQ <- req:
		return nil
	default:
		d.finish(errControlSendOverflow, CloseReasonControlSendOverflow)
		return errControlSendOverflow
	}
}

// checkControlFrameSize refuses a control frame the wire layer would reject.
// Rejecting it before it reaches the writer keeps an oversized frame (for
// example a command-record payload) from surfacing as a connection failure:
// the caller gets a descriptive error and the session stays usable.
func checkControlFrameSize(f Frame) error {
	if f.Binary != nil {
		return nil
	}
	// Marshaling the wireFrame twice would be wasteful; the JSON payload plus
	// the type/seq envelope is close enough to the wire size for a guard, and
	// the exact bound is still enforced by the FrameConn writer.
	if len(f.JSON)+len(f.Type)+64 > MaxControlFrame {
		return fmt.Errorf("%w: %d bytes > %d", ErrControlFrameTooLarge, len(f.JSON)+len(f.Type)+64, MaxControlFrame)
	}
	return nil
}

func urgentControl(f Frame) bool {
	switch f.Type {
	case FrameClose, FrameAck, FrameCmdError:
		return true
	default:
		return false
	}
}

// writeLoop is the connection's only writer. Binary frames are written one
// at a time, and urgent control frames jump ahead of queued ordinary
// control frames between fragments.
func (d *Dispatch) writeLoop() {
	defer close(d.writerDone)
	for {
		select {
		case req := <-d.urgentQ:
			d.writeControl(req)
			continue
		default:
		}
		select {
		case req := <-d.urgentQ:
			d.writeControl(req)
		case req := <-d.sendQ:
			d.writeControl(req)
		case req := <-d.streamWriteQ:
			d.writeBinary(req)
		case <-d.ctx.Done():
			return
		}
	}
}

// writeControl writes one queued control frame under the dispatch's own
// lifetime, not the caller's; the caller's context only gates enqueueing so
// a deferred cancel cannot drop an already queued ack.
func (d *Dispatch) writeControl(req sendReq) {
	err := d.fc.WriteFrame(d.ctx, req.frame)
	if err != nil && d.ctx.Err() == nil {
		d.finish(err, "write-failed")
	}
	if req.done != nil {
		select {
		case req.done <- err:
		default:
		}
	}
}

func (d *Dispatch) writeBinary(req binaryWrite) {
	var err error
	if req.ctx.Err() != nil {
		err = req.ctx.Err()
	} else if err = d.fc.WriteFrame(req.ctx, req.frame); err != nil && req.ctx.Err() == nil {
		d.finish(err, "write-failed")
	}
	req.done <- err
}

// writeFrame submits one binary frame to the writer and waits for it. The
// caller's context cancels an in-flight frame write; a session that ends while
// the frame is on the wire does not cancel the wait, because the outcome of a
// frame the writer already accepted is what the caller must report.
//
// Waiting for that outcome is what keeps the result deterministic. The write
// context is a child of the dispatch's context, so a session teardown cancels
// it too; racing that cancel against the writer's acknowledgement used to
// report io.EOF for a frame that had in fact reached the peer, which is how a
// peer that reads a frame and then closes appeared as a failed write.
func (d *Dispatch) writeFrame(ctx context.Context, f Frame) error {
	req := binaryWrite{frame: f, ctx: ctx, done: make(chan error, 1)}
	select {
	case d.streamWriteQ <- req:
	case <-ctx.Done():
		if d.ctx.Err() != nil {
			return streamErr(d)
		}
		return ctx.Err()
	case <-d.writerDone:
		return streamErr(d)
	case <-d.ctx.Done():
		return streamErr(d)
	}
	// Accepted: the writer reports the frame's own result before it stops, and
	// writerDone covers a request that raced the writer's shutdown. Waiting
	// here therefore always terminates.
	select {
	case err := <-req.done:
		return d.writeResult(ctx, err)
	case <-ctx.Done():
		if d.ctx.Err() == nil {
			// The write deadline canceled the frame write.
			return ctx.Err()
		}
	case <-d.writerDone:
		// The writer stopped; a frame that was in flight settled before
		// writerDone closed and a request that raced the shutdown has no
		// result.
		select {
		case err := <-req.done:
			return d.writeResult(ctx, err)
		default:
			return streamErr(d)
		}
	}
	// The dispatch ended and canceled the write context; the writer still
	// settles the in-flight frame before it closes writerDone.
	select {
	case err := <-req.done:
		return d.writeResult(ctx, err)
	case <-d.writerDone:
		select {
		case err := <-req.done:
			return d.writeResult(ctx, err)
		default:
			return streamErr(d)
		}
	}
}

// writeResult maps a settled frame write to the caller's error. A successful
// write wins over a concurrently canceled context: the frame is on the wire.
func (d *Dispatch) writeResult(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if d.Err() != nil {
		// The session ended (the write context is its child, so the cancel is
		// explained by the dispatch), and the dispatch reason is the real one.
		return d.Err()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Stream returns the SSH-facing net.Conn. It is the only consumer of binary
// frames on this connection.
func (d *Dispatch) Stream() net.Conn { return d.stream }

// Done is closed when the reader stops.
func (d *Dispatch) Done() <-chan struct{} { return d.done }

// Err reports the terminal error, io.EOF for a clean close.
func (d *Dispatch) Err() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.finished {
		return nil
	}
	if d.err == nil {
		return io.EOF
	}
	return d.err
}

// Close shuts the reader, the writer and the underlying connection down.
func (d *Dispatch) Close() error {
	// Going through finish guarantees Err() is non-nil (io.EOF unless the
	// reader already recorded a real error) before Close returns.
	d.finish(io.EOF, "dispatch-closed")
	select {
	case <-d.done:
	case <-time.After(2 * time.Second):
	}
	select {
	case <-d.writerDone:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// streamErr never returns nil to a blocked SSH reader: a closed session with
// no recorded error is reported as io.EOF.
func streamErr(d *Dispatch) error {
	if err := d.Err(); err != nil {
		return err
	}
	return io.EOF
}

// BinaryStream adapts one Dispatch to a net.Conn for x/crypto/ssh. Writes
// are split into bounded binary frames; reads splice frames back together.
type BinaryStream struct {
	dispatch *Dispatch

	mu     sync.Mutex
	buf    []byte
	closed bool
	once   sync.Once

	readDL  deadlineState
	writeDL deadlineState
}

var _ net.Conn = (*BinaryStream)(nil)

// Read returns bytes from the current frame, waking early when the read
// deadline is set or cleared while blocked. Frames already queued when the
// dispatch ends are delivered first: the terminal error is reported only
// after the closed queue has been drained, so a peer that closes right after
// its last write cannot truncate the stream.
func (s *BinaryStream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			s.mu.Unlock()
			return n, nil
		}
		if s.closed {
			s.mu.Unlock()
			return 0, streamErr(s.dispatch)
		}
		s.mu.Unlock()

		deadline, changed := s.readDL.snapshot()
		timer, timeout := deadlineTimer(deadline)
		select {
		case b, ok := <-s.dispatch.binary:
			stopTimer(timer)
			if !ok {
				return 0, streamErr(s.dispatch)
			}
			s.dispatch.takeQueued(len(b))
			s.mu.Lock()
			s.buf = b
			s.mu.Unlock()
		case <-changed:
			stopTimer(timer)
		case <-timeout:
			return 0, deadlineError("read")
		}
	}
}

// Write splits p into binary frames no larger than MaxBinaryFrame. The write
// deadline applies to each frame and to a currently blocked write.
func (s *BinaryStream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		select {
		case <-s.dispatch.ctx.Done():
			return written, streamErr(s.dispatch)
		default:
		}
		n := len(p)
		if n > MaxBinaryFrame {
			n = MaxBinaryFrame
		}
		ctx, cancel := s.writeContext()
		err := s.dispatch.writeFrame(ctx, Frame{Type: FrameData, Binary: p[:n]})
		timedOut := s.writeDL.expired()
		cancel()
		if err != nil {
			if timedOut {
				return written, deadlineError("write")
			}
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// writeContext cancels the frame write when the write deadline expires or
// changes to an earlier instant.
func (s *BinaryStream) writeContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(s.dispatch.ctx)
	go func() {
		for {
			deadline, changed := s.writeDL.snapshot()
			timer, timeout := deadlineTimer(deadline)
			select {
			case <-changed:
				stopTimer(timer)
			case <-timeout:
				cancel()
				return
			case <-ctx.Done():
				stopTimer(timer)
				return
			}
		}
	}()
	return ctx, cancel
}

// Close shuts the shared connection down once.
func (s *BinaryStream) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		_ = s.dispatch.Close()
	})
	return nil
}

// SetDeadline sets both the read and the write deadline.
func (s *BinaryStream) SetDeadline(t time.Time) error {
	s.readDL.set(t)
	s.writeDL.set(t)
	return nil
}

// SetReadDeadline affects future reads and any read blocked right now.
func (s *BinaryStream) SetReadDeadline(t time.Time) error {
	s.readDL.set(t)
	return nil
}

// SetWriteDeadline affects future writes and any write blocked right now.
func (s *BinaryStream) SetWriteDeadline(t time.Time) error {
	s.writeDL.set(t)
	return nil
}

// LocalAddr and RemoteAddr are fixed pipe addresses; the transport is a
// WebSocket and has no meaningful socket addresses.
func (s *BinaryStream) LocalAddr() net.Addr  { return pipeAddr{} }
func (s *BinaryStream) RemoteAddr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "quickrelay" }
func (pipeAddr) String() string  { return "relay" }

// deadlineState holds one net.Conn deadline and notifies blocked I/O when it
// changes.
type deadlineState struct {
	mu      sync.Mutex
	at      time.Time
	changed chan struct{}
}

func (d *deadlineState) snapshot() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return d.at, d.changed
}

func (d *deadlineState) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = t
	if d.changed == nil {
		d.changed = make(chan struct{})
		return
	}
	close(d.changed)
	d.changed = make(chan struct{})
}

func (d *deadlineState) expired() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.at.IsZero() && !time.Now().Before(d.at)
}

func deadlineTimer(t time.Time) (*time.Timer, <-chan time.Time) {
	if t.IsZero() {
		return nil, nil
	}
	wait := time.Until(t)
	if wait <= 0 {
		timer := time.NewTimer(0)
		return timer, timer.C
	}
	timer := time.NewTimer(wait)
	return timer, timer.C
}

func stopTimer(t *time.Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func deadlineError(op string) error {
	return fmt.Errorf("proto: %s deadline exceeded: %w", op, os.ErrDeadlineExceeded)
}
