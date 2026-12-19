package agent

import (
	"sync"
	"testing"
	"time"
)

// blockingShellCloser is a shell channel whose Close blocks until it is
// released, like a channel close stuck behind a wedged transport.
type blockingShellCloser struct {
	release chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newBlockingShellCloser() *blockingShellCloser {
	return &blockingShellCloser{release: make(chan struct{}), closed: make(chan struct{})}
}

func (b *blockingShellCloser) Close() error {
	b.once.Do(func() { close(b.closed) })
	<-b.release
	return nil
}

// TestInterruptDoesNotBlockOnShellClose pins that an interrupt never waits for
// the shell channel it is closing. The close is what unblocks the pending
// command read, so a close stuck behind a wedged transport used to hang the
// interrupt itself: Ctrl-C stopped working exactly when it was needed most,
// and the operator could not get back to the prompt.
func TestInterruptDoesNotBlockOnShellClose(t *testing.T) {
	closer := newBlockingShellCloser()
	defer close(closer.release)
	sess := &Session{
		shell:     closer,
		executing: true,
	}

	done := make(chan struct{})
	go func() {
		sess.Interrupt()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Interrupt waited for the blocked shell close")
	}

	// The close still happened, just off the interrupt's path.
	select {
	case <-closer.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("interrupt did not close the shell channel")
	}
	if !sess.takeInterrupted() {
		t.Fatal("interrupt did not mark the command as interrupted")
	}
	sess.shellMu.Lock()
	shell := sess.shell
	sess.shellMu.Unlock()
	if shell != nil {
		t.Fatal("interrupt kept the shell channel instead of dropping it")
	}
}
