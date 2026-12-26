package agent

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// gatedReader parks its first Read until the test releases it, then yields one
// line at once; later Reads park until cleanup so the scan goroutine neither
// reaches EOF early nor lingers. The test observes where Run is parked through
// synctest.Wait and the bubble's virtual clock, not through signals from this
// reader: Wait returns only once every other goroutine in the bubble is
// durably blocked, and the release order below is what puts the line in front
// of the grace branch's inner select.
type gatedReader struct {
	line    string
	release chan struct{}
	park    chan struct{}
	reads   atomic.Int32
}

func (r *gatedReader) Read(p []byte) (int, error) {
	if r.reads.Add(1) == 1 {
		<-r.release
		return copy(p, r.line), nil
	}
	<-r.park
	return 0, io.EOF
}

// TestRunGraceBranchPrefersTerminated pins the grace branch to ErrTerminated
// when a SIGTERM's bye echo also left an agent-quit SessionClosedError:
// termination outranks the session error, as the normal input branch and
// sessionEnd already do.
//
// The ordering is enforced with testing/synctest instead of wall-clock luck.
// The line can only reach stdin.lines after the test releases it, so when the
// first Wait finds the bubble blocked the select Run waits in is the outer one
// in the code as it stands. Closing s.ended makes the ended case its only
// ready one, and the second Wait holds the release until Run blocks again,
// which in the code as it stands is the grace branch's inner select. A
// goroutine parked in a sleep also counts as blocked, so the protocol is
// backed by a measurement rather than structure alone: the bubble's fake
// clock advances only while every goroutine is idle, and the test requires
// zero virtual time between the commit and the result - any advance means a
// wait or timer took part in the ordering, and the case goes red instead of
// grading through it silently. With no advance, the released line is the only
// thing the inner select can have answered, and the required parse-error
// response on stdout proves the result came from handling that line rather
// than from the session ending underneath it. Deleting only the grace
// branch's terminated check therefore turns this red through takeSessionErr.
func TestRunGraceBranchPrefersTerminated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in := &gatedReader{
			line:    "not-a-real-command\n",
			release: make(chan struct{}),
			park:    make(chan struct{}),
		}
		s := &Session{
			ended: make(chan struct{}),
		}
		// Closing the test-owned channels is idempotent and shared between
		// the scenario and the cleanup, so a failure part-way through still
		// lets the scan goroutine and Run wind down and exit: the cleanup
		// functions run inside the bubble, synctest.Test returns only after
		// every bubble goroutine has exited, and one that cannot exit shows
		// up as this test's deadlock failure instead of lingering until the
		// test process ends.
		closeEnded := sync.OnceFunc(func() { close(s.ended) })
		closeRelease := sync.OnceFunc(func() { close(in.release) })
		closePark := sync.OnceFunc(func() { close(in.park) })
		t.Cleanup(func() { closeEnded(); closeRelease(); closePark() })

		// The state a terminated session has after the relay echoes our bye:
		// terminated is set and an agent-quit error is recorded before ended
		// closes.
		s.terminated.Store(true)
		s.setSessionErr(&SessionClosedError{Reason: "agent-quit"})

		runErr := make(chan error, 1)
		var out bytes.Buffer
		go func() { runErr <- s.Run(in, &out) }()

		synctest.Wait()

		// Ordering discipline measured on the bubble's virtual clock: the
		// clock advances only while the whole bubble is idle, so any advance
		// between committing Run to the grace branch and the result means the
		// timer (or an injected wait) took part in the ordering.
		commit := time.Now()
		closeEnded()
		synctest.Wait()
		closeRelease()
		err := <-runErr
		if elapsed := time.Since(commit); elapsed != 0 {
			t.Fatalf("virtual clock advanced %v between committing Run to the grace branch and "+
				"the result; the bubble went idle, so a timer or an injected wait decided the "+
				"ordering instead of the released line", elapsed)
		}
		if !strings.Contains(out.String(), `"error"`) {
			t.Fatalf("no parse-error response on stdout (%q); the released line was not "+
				"answered by the grace branch", out.String())
		}
		if errors.Is(err, ErrTerminated) {
			return
		}
		var closed *SessionClosedError
		if errors.As(err, &closed) {
			t.Fatalf("grace branch returned the session error (%v); it must prefer ErrTerminated "+
				"- terminated precedence is missing before takeSessionErr", err)
		}
		t.Fatalf("grace branch returned %v, want ErrTerminated", err)
	})
}
