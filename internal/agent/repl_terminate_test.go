package agent

import (
	"bytes"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// gatedReader parks its first Read until the test releases it, then yields one
// line; later Reads park until cleanup so the scan goroutine neither reaches EOF
// nor lingers. entered is closed on the first Read, which tells the test Run is
// parked in its select with no line available yet.
type gatedReader struct {
	line    string
	entered chan struct{}
	release chan struct{}
	park    chan struct{}
	reads   atomic.Int32
}

func (r *gatedReader) Read(p []byte) (int, error) {
	if r.reads.Add(1) == 1 {
		close(r.entered)
		<-r.release
		return copy(p, r.line), nil
	}
	<-r.park
	return 0, io.EOF
}

// TestRunGraceBranchPrefersTerminated pins the grace branch to ErrTerminated
// when a SIGTERM's bye echo also left an agent-quit SessionClosedError:
// termination outranks the session error, as the normal input branch and
// sessionEnd already do. Deterministic without sleeps: close s.ended while stdin
// is parked so the outer select can only take the grace branch, then hand over a
// non-command line (so handleLine returns false rather than quitting) for the
// inner select to take. The red only ever originates from this branch, which is
// what proves the grace path was exercised.
func TestRunGraceBranchPrefersTerminated(t *testing.T) {
	in := &gatedReader{
		line:    "not-a-real-command\n",
		entered: make(chan struct{}),
		release: make(chan struct{}),
		park:    make(chan struct{}),
	}
	t.Cleanup(func() { close(in.park) })

	s := &Session{
		ended: make(chan struct{}),
	}
	// The state a terminated session has after the relay echoes our bye:
	// terminated is set and an agent-quit error is recorded before ended closes.
	s.terminated.Store(true)
	s.setSessionErr(&SessionClosedError{Reason: "agent-quit"})

	runErr := make(chan error, 1)
	var out bytes.Buffer
	go func() { runErr <- s.Run(in, &out) }()

	select {
	case <-in.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("stdin reader never entered Read")
	}

	// s.ended is the only ready case, so Run commits to the grace branch; then
	// release hands over the queued line for the inner select to take.
	close(s.ended)
	close(in.release)

	select {
	case err := <-runErr:
		if errors.Is(err, ErrTerminated) {
			return
		}
		var closed *SessionClosedError
		if errors.As(err, &closed) {
			t.Fatalf("grace branch returned the session error (%v); it must prefer ErrTerminated "+
				"- terminated precedence is missing before takeSessionErr", err)
		}
		if err != nil {
			t.Fatalf("grace branch returned %v, want ErrTerminated", err)
		}
		t.Fatal("grace branch returned nil, want ErrTerminated")
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not finish after the grace line was handed over")
	}
}
