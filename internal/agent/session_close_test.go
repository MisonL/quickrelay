package agent

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// wedgedShellCloser blocks in Close like a channel close stuck behind a wedged
// transport, and reports when the close was entered and when it returned.
type wedgedShellCloser struct {
	entered  chan struct{}
	returned chan struct{}
	release  chan struct{}
	once     sync.Once
}

func newWedgedShellCloser() *wedgedShellCloser {
	return &wedgedShellCloser{
		entered:  make(chan struct{}),
		returned: make(chan struct{}),
		release:  make(chan struct{}),
	}
}

func (w *wedgedShellCloser) Close() error {
	w.once.Do(func() { close(w.entered) })
	defer close(w.returned)
	<-w.release
	return nil
}

// quietFrameConn is a relay connection that records its close.
type quietFrameConn struct{ closed atomic.Bool }

func (c *quietFrameConn) ReadFrame(context.Context) (proto.Frame, error) {
	return proto.Frame{}, io.EOF
}

func (c *quietFrameConn) WriteFrame(context.Context, proto.Frame) error { return nil }

func (c *quietFrameConn) Close(string) error {
	c.closed.Store(true)
	return nil
}

// TestCloseDoesNotWaitForeverOnShellClose pins F15: Session.Close sits on the
// exit path (cmd/agent defers it, and the SIGTERM watchdog runs it), while the
// shell channel's Close blocks when the transport is wedged. The wait must be
// bounded, the other handles must still be released while the shell is stuck,
// and the session must be marked ended so anything waiting on Done moves on.
func TestCloseDoesNotWaitForeverOnShellClose(t *testing.T) {
	old := closeGrace
	closeGrace = 50 * time.Millisecond
	t.Cleanup(func() { closeGrace = old })

	shell := newWedgedShellCloser()
	fc := &quietFrameConn{}
	sess := &Session{shell: shell, fc: fc, ended: make(chan struct{})}

	returned := make(chan struct{})
	go func() {
		sess.Close()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited for the wedged shell channel")
	}
	select {
	case <-sess.Done():
	default:
		t.Fatal("Close returned without ending the session")
	}

	// A wedged shell close must not hold the relay connection open.
	deadline := time.Now().Add(2 * time.Second)
	for !fc.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !fc.closed.Load() {
		t.Fatal("the relay connection was not closed while the shell was wedged")
	}

	// Releasing the wedge finishes the teardown Close left running, so the
	// resources are still freed.
	close(shell.release)
	select {
	case <-shell.returned:
	case <-time.After(2 * time.Second):
		t.Fatal("the shell channel was never closed")
	}
}
