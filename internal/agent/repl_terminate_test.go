package agent

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedReader parks its first Read until the test releases it, then yields one
// complete line; every later Read parks until cleanup so the scan goroutine
// neither reaches EOF nor lingers past the test. The first Read announcing
// itself (entered) is how the test learns the stdin reader goroutine is parked,
// which in turn means Run must be parked in its select with no line available.
type gatedReader struct {
	line    string
	entered chan struct{}
	release chan struct{}
	park    chan struct{}
	reads   atomic.Int32
	once    sync.Once
}

func (r *gatedReader) Read(p []byte) (int, error) {
	if r.reads.Add(1) == 1 {
		r.once.Do(func() { close(r.entered) })
		<-r.release
		return copy(p, r.line), nil
	}
	<-r.park
	return 0, io.EOF
}

// TestRunGraceBranchPrefersTerminated pins the terminated precedence on the
// session-ended grace branch. When the session was terminated but the relay's
// bye echo (agent-quit) also recorded a SessionClosedError, Run must report
// ErrTerminated - the same precedence the normal and EOF branches use. The
// scenario is "terminated, a session error is set, the session has ended, and a
// command line is already queued on the input pipe": it happens whenever an
// agent fed a piped script is terminated before the reader drains that line.
//
// The construction is deterministic without sleeps or timing luck:
//   - the reader parks in its first Read, so stdin.lines is empty and Run parks
//     in the outer select;
//   - closing s.ended is the only case that can become ready, so the parked
//     outer select commits to the grace branch (a goroutine already parked in a
//     select is committed to the case that wakes it; a line handed over later
//     cannot reroll that choice);
//   - releasing the reader afterwards puts the line into stdin.lines, which the
//     grace branch's inner select is now blocked on, so the line arrives well
//     inside the 50 ms window rather than the timer firing first.
//
// The queued line is not a command (so handleLine does not dispatch over the
// transport, and it is not quit, so Run falls through to the session-end branch
// under test rather than finishQuit).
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
	// The exact state a terminated session has after the relay echoes our bye:
	// terminated is set, an agent-quit SessionClosedError is recorded, and the
	// ended channel is about to be closed.
	s.terminated.Store(true)
	s.setSessionErr(&SessionClosedError{Reason: "agent-quit"})

	runErr := make(chan error, 1)
	var out bytes.Buffer
	go func() { runErr <- s.Run(in, &out) }()

	// Wait until the stdin reader is parked in Read: that proves Run has reached
	// its select with no line available yet.
	select {
	case <-in.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("stdin reader never entered Read")
	}

	// Only s.ended can wake the parked select, so Run enters the grace branch.
	close(s.ended)
	// Now hand over the queued line so the grace branch's inner select takes it.
	close(in.release)

	select {
	case err := <-runErr:
		if errors.Is(err, ErrTerminated) {
			// Green once the grace branch checks terminated before the session
			// error, matching the normal branch and sessionEnd.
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
