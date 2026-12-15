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
const (
	DefaultStreamQueue  = 32
	DefaultStreamBudget = 4 << 20
)

var (
	errControlOverflow = fmt.Errorf("proto: control queue overflow")
	errStreamOverflow  = fmt.Errorf("proto: stream backpressure overflow")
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

	budget  int
	binMu   sync.Mutex
	queued  int
	writeMu sync.Mutex

	mu       sync.Mutex
	err      error
	finished bool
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
// budget without allocating 4 MiB.
func newDispatchLimits(parent context.Context, fc FrameConn, controlCap, streamCap, streamBudget int) *Dispatch {
	if controlCap <= 0 {
		controlCap = DefaultControlQueue
	}
	if streamCap <= 0 {
		streamCap = DefaultStreamQueue
	}
	if streamBudget <= 0 {
		streamBudget = DefaultStreamBudget
	}
	ctx, cancel := context.WithCancel(parent)
	d := &Dispatch{
		fc:      fc,
		ctx:     ctx,
		cancel:  cancel,
		control: make(chan Frame, controlCap),
		binary:  make(chan []byte, streamCap),
		done:    make(chan struct{}),
		budget:  streamBudget,
	}
	d.stream = &BinaryStream{dispatch: d, fc: fc}
	go d.readLoop()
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
				d.finish(errStreamOverflow, "stream-backpressure")
				return
			}
			d.queued += len(f.Binary)
			d.binMu.Unlock()
			select {
			case d.binary <- f.Binary:
			default:
				d.finish(errStreamOverflow, "stream-backpressure")
				return
			}
		case f.Type == FrameClose:
			// Deliver the close frame so the consumer can read the reason,
			// then end the reader. A full queue still ends the session.
			select {
			case d.control <- f:
			default:
			}
			d.finish(io.EOF, "peer-closed")
			return
		default:
			select {
			case d.control <- f:
			default:
				d.finish(errControlOverflow, "control-overflow")
				return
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

func (d *Dispatch) finish(err error, reason string) {
	d.once.Do(func() {
		d.mu.Lock()
		d.err = err
		d.finished = true
		d.mu.Unlock()
		d.cancel()
		close(d.binary)
		close(d.control)
		close(d.done)
		// The reader is the only goroutine that closes the queues; the
		// FrameConn teardown happens after they are closed so external
		// Close callers never race a concurrent channel send.
		_ = d.fc.Close(reason)
	})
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

// SendControl writes one control frame through the dispatch's connection.
// Handshake frames use this path so the same Dispatch instance owns the
// connection from the first frame onward. Control and binary writes share
// one mutex so frames from the two paths never interleave.
func (d *Dispatch) SendControl(ctx context.Context, f Frame) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.fc.WriteFrame(ctx, f)
}

// writeFrame is the binary-stream write path, serialized with SendControl.
func (d *Dispatch) writeFrame(ctx context.Context, f Frame) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.fc.WriteFrame(ctx, f)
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

// Close shuts the reader and the underlying connection down. The read loop
// performs the actual close so it is the only closer of the queues.
func (d *Dispatch) Close() error {
	d.cancel()
	_ = d.fc.Close("dispatch-closed")
	select {
	case <-d.done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// BinaryStream adapts one Dispatch to a net.Conn for x/crypto/ssh. Writes
// are split into bounded binary frames; reads splice frames back together.
type BinaryStream struct {
	dispatch *Dispatch
	fc       FrameConn

	mu     sync.Mutex
	buf    []byte
	closed bool
	once   sync.Once

	readDL  deadlineState
	writeDL deadlineState
}

var _ net.Conn = (*BinaryStream)(nil)

// Read returns bytes from the current frame, waking early when the read
// deadline is set or cleared while blocked.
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
			return 0, s.dispatch.Err()
		}
		s.mu.Unlock()

		deadline, changed := s.readDL.snapshot()
		timer, timeout := deadlineTimer(deadline)
		select {
		case b, ok := <-s.dispatch.binary:
			stopTimer(timer)
			if !ok {
				return 0, s.dispatch.Err()
			}
			s.dispatch.takeQueued(len(b))
			s.mu.Lock()
			s.buf = b
			s.mu.Unlock()
		case <-changed:
			stopTimer(timer)
		case <-timeout:
			return 0, deadlineError("read")
		case <-s.dispatch.ctx.Done():
			stopTimer(timer)
			return 0, s.dispatch.Err()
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
			return written, s.dispatch.Err()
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
