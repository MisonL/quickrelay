package agent

import (
	"bufio"
	"errors"
	"io"
	"strings"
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

// recordingShell is a shell channel that reports when it was closed.
type recordingShell struct {
	closed chan struct{}
	once   sync.Once
}

func (r *recordingShell) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

// TestInterruptWhileTheShellOpensIsNotSwallowed pins H2: an interrupt that
// lands while the shell is being opened must never be swallowed. The session
// used to look idle in the moment between "the open finished" and "the shell
// was installed" - no opening state, no running command - so an interrupt
// landing there was dropped and the command ran as if Ctrl-C had never been
// pressed.
//
// The test fires the interrupt exactly in that moment when the session looks
// idle, and otherwise after the install: either way the interrupt has to be
// honoured (the command is refused or interrupted) and the shell channel has
// to be closed.
func TestInterruptWhileTheShellOpensIsNotSwallowed(t *testing.T) {
	shell := &recordingShell{closed: make(chan struct{})}
	sess := &Session{}
	opened := make(chan struct{})
	sess.openShellFn = func() (shellCloser, io.WriteCloser, *bufio.Reader, error) {
		close(opened)
		return shell, nopWriteCloser{}, bufio.NewReader(strings.NewReader("")), nil
	}

	interrupted := make(chan struct{})
	go func() {
		defer close(interrupted)
		<-opened
		deadline := time.Now().Add(200 * time.Millisecond)
		for {
			sess.shellMu.Lock()
			looksIdle := !sess.opening && !sess.executing && sess.shell == nil
			sess.shellMu.Unlock()
			if looksIdle {
				// The session looks idle while the open is in flight: this
				// is the moment an interrupt used to be swallowed.
				sess.Interrupt()
				return
			}
			if time.Now().After(deadline) {
				// The session never looked idle: the opening state covers
				// the installation, so the interrupt lands on the installed
				// shell and interrupts the command.
				sess.Interrupt()
				return
			}
			time.Sleep(50 * time.Microsecond)
		}
	}()

	_, _, err := sess.beginExec()
	// Bounded wait (item 202): the helper goroutine only returns after the
	// shell-open hook fires; if beginExec ever stops calling the hook this
	// receive would block the agent package into the go-test timeout instead
	// of failing the case.
	select {
	case <-interrupted:
	case <-time.After(3 * time.Second):
		t.Fatal("the interrupt goroutine never finished (shell-open hook not reached?)")
	}

	honoured := errors.Is(err, ErrInterrupted)
	if sess.takeInterrupted() {
		honoured = true
	}
	if !honoured {
		t.Fatal("the interrupt was swallowed: the session looked idle while the shell was opening")
	}
	select {
	case <-shell.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the interrupted shell channel was not closed")
	}
	sess.shellMu.Lock()
	installed := sess.shell
	sess.shellMu.Unlock()
	if installed != nil {
		t.Fatal("the interrupted shell is still installed; the command could run")
	}
}
