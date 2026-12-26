package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/msg"
)

// recordingShellIn is the cached shell channel's stdin. It records every byte the
// agent writes to it, so a command that reaches the host after the session was
// terminated is caught even though the write itself succeeds: nothing here fails
// early enough to hide the command.
type recordingShellIn struct {
	mu  sync.Mutex
	cmd []byte
}

func (r *recordingShellIn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.cmd = append(r.cmd, p...)
	r.mu.Unlock()
	return len(p), nil
}

func (r *recordingShellIn) Close() error { return nil }

func (r *recordingShellIn) written() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.cmd)
}

// cachedShellSession returns a session whose cached shell is live and whose host
// answers one command with a done line. The answer matters to the red side: a
// command that starts after Terminate runs to completion and the REPL reports it
// as done, instead of failing on a torn-down transport where the failure would
// mask which error the caller was handed.
//
// streams is left nil so Terminate is sequenced, not raced: with no bye there is
// no relay echo, and this hand-built session has no control consumer, so once
// Terminate returns the session has no interrupt source left. The state it leaves
// is the one a command finds after Connect opened the shell up front.
func cachedShellSession(t *testing.T) (*Session, *recordingShellIn) {
	t.Helper()
	in := &recordingShellIn{}
	sess := &Session{
		shell:  &recordingShell{closed: make(chan struct{})},
		in:     in,
		reader: bufio.NewReader(strings.NewReader(`{"id":1,"done":true,"exit":0}` + "\n")),
		ended:  make(chan struct{}),
	}
	return sess, in
}

// assertExecNotHalfStarted checks that refusing a command leaves no in-flight
// state behind: no command is marked running, no interrupt flag is parked for the
// next command to consume, and the cached shell stays installed so Close owns it.
func assertExecNotHalfStarted(t *testing.T, sess *Session) {
	t.Helper()
	sess.shellMu.Lock()
	defer sess.shellMu.Unlock()
	if sess.executing {
		t.Errorf("refused command left the session marked as executing")
	}
	if sess.opening {
		t.Errorf("refused command left the session marked as opening")
	}
	if sess.interrupted {
		t.Errorf("refused command left an interrupt flag for the next command to consume")
	}
	if sess.shell == nil {
		t.Errorf("refused command dropped the cached shell, which Close owns")
	}
}

// TestTerminateBeforeExecStarts covers a termination that lands before a command
// begins: the interrupt finds nothing running, so it aborts nothing, and the
// queued command used to be handed the cached shell anyway.
//
// This is beginExec's half of the same gap PR #57 closed in beginTransfer: the
// terminated/closing check sat on the branch that opens a new shell, and Connect
// opens the shell up front, so the cached branch skipped it. What the operator
// saw was a command sent to the host after asking to stop, reported as done,
// instead of the normal end SIGTERM is declared to be (no extra line, exit 0).
func TestTerminateBeforeExecStarts(t *testing.T) {
	t.Run("exec is refused", func(t *testing.T) {
		sess, in := cachedShellSession(t)
		sess.Terminate()

		exit, err := sess.Exec("echo after-terminate", false, io.Discard)

		if got := in.written(); got != "" {
			t.Fatalf("exec started after Terminate wrote to the cached shell channel: %s", got)
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("exec started after Terminate = %v (exit %d), want ErrTerminated", err, exit)
		}
		assertExecNotHalfStarted(t, sess)
	})

	// --fresh is not a separate entry gate: Exec carries it as a field of the
	// same request written to the same shell (session.go, shellRequest.Fresh), so
	// it is refused by the same check and the request never leaves the agent.
	t.Run("fresh exec is refused", func(t *testing.T) {
		sess, in := cachedShellSession(t)
		sess.Terminate()

		exit, err := sess.Exec("echo after-terminate-fresh", true, io.Discard)

		if got := in.written(); got != "" {
			t.Fatalf("fresh exec started after Terminate wrote to the cached shell channel: %s", got)
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("fresh exec started after Terminate = %v (exit %d), want ErrTerminated", err, exit)
		}
		assertExecNotHalfStarted(t, sess)
	})

	// Close reaches the same branch through the other flag. Its detach bounds the
	// wait for shellMu and gives up, so the shell stays cached while the session
	// is already closing, which is the state a command can find.
	t.Run("closing session refuses before starting", func(t *testing.T) {
		oldTimeout := detachLockTimeout
		detachLockTimeout = 5 * time.Millisecond
		t.Cleanup(func() { detachLockTimeout = oldTimeout })

		sess, in := cachedShellSession(t)
		sess.shellMu.Lock()
		sess.Close()
		sess.shellMu.Unlock()

		exit, err := sess.Exec("echo after-close", false, io.Discard)

		if got := in.written(); got != "" {
			t.Fatalf("exec started after Close wrote to the cached shell channel: %s", got)
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("exec started after Close = %v (exit %d), want ErrTerminated", err, exit)
		}
		assertExecNotHalfStarted(t, sess)
	})
}

// TestTerminateBeforeExecWritesNoResponseLine covers the half the operator sees.
// On success dispatch writes no response line of its own; the line a completed
// command shows on the terminal is the host's output streamed through execWithID.
// A command that ran after the termination therefore reaches the terminal as an
// answer nobody asked for any more. SIGTERM is declared to end the session
// without it.
func TestTerminateBeforeExecWritesNoResponseLine(t *testing.T) {
	t.Run("exec writes nothing", func(t *testing.T) {
		sess, _ := cachedShellSession(t)
		sess.Terminate()
		out := &bytes.Buffer{}

		sess.dispatch(Request{ID: 1, Op: "exec", Cmd: "echo after-terminate"}, out)

		if lines := shellOutputLines(out); len(lines) != 0 {
			t.Fatalf("early Terminate wrote exec output, want none: %v", lines)
		}
	})

	t.Run("fresh exec writes nothing", func(t *testing.T) {
		sess, _ := cachedShellSession(t)
		sess.Terminate()
		out := &bytes.Buffer{}

		sess.dispatch(Request{ID: 2, Op: "exec", Cmd: "echo after-terminate-fresh", Fresh: true}, out)

		if lines := shellOutputLines(out); len(lines) != 0 {
			t.Fatalf("early Terminate wrote fresh exec output, want none: %v", lines)
		}
	})
}

// TestRefusedExecLeavesNothingForInterruptToMark pins where the check sits, not
// just that it exists. An interrupt that lands after a refusal must find the
// session idle: the in-flight flags are only raised once the check has passed, so
// no interleaving can let the interrupt mark a command that never started, drop
// the cached shell, and leave the operator's next command to open a new channel
// for no reason.
//
// The interleaving is the one transfer() performs on its own (beginExec, then the
// interrupt from another goroutine, then endExec in execWithID's defer); running
// the three steps in order here makes the window deterministic without a hook in
// the product.
func TestRefusedExecLeavesNothingForInterruptToMark(t *testing.T) {
	sess, _ := cachedShellSession(t)
	sess.Terminate()

	_, _, err := sess.beginExec()
	if !errors.Is(err, ErrTerminated) {
		t.Fatalf("beginExec after Terminate = %v, want ErrTerminated", err)
	}
	// execWithID calls endExec only after beginExec succeeds, so the refused
	// command's flags are whatever beginExec left behind.
	sess.Interrupt()

	sess.shellMu.Lock()
	marked := sess.interrupted
	shell := sess.shell
	executing := sess.executing
	sess.shellMu.Unlock()
	if executing {
		t.Fatalf("refused command left the session marked as executing")
	}
	if marked {
		t.Fatalf("an interrupt after the refusal marked a command that never started")
	}
	if shell == nil {
		t.Fatalf("the interrupt dropped the cached shell of a command that never started")
	}
}

// openShellFailure is the injected error the failing shell-open hook returns.
var openShellFailure = errors.New("injected shell-open failure")

// TestTerminateWhileTheShellOpens covers the one window beginExec leaves after
// the initial check: the signal lands while the shell is opening. Terminate
// stores its flag first and interrupts afterwards, so with an open in flight
// interruptExec marks the command interrupted AND the termination flag stands.
// The final critical section then sees both, and SIGTERM is declared to end the
// session without a response line (docs/config.md), so the termination must
// outrank the interrupt here - the same precedence execWithID's read loop gives
// it. Ctrl-C marks only the interrupt and keeps its answer line
// (TestInterruptWhileTheShellOpensIsNotSwallowed pins that half).
//
// The window is pinned on both sides of the open: when the open succeeds and
// when the open itself fails. On the failure side the open's error used to
// escape to repl.go's general exec error branch, which wrote a response line
// and set the session error during what SIGTERM declared to be a silent normal
// end. Nothing of this command had started there either - no command byte
// reached the host - so the termination outranks that error too (round 5 P2;
// the CHANGELOG entry states why this is a different class from the failures
// PR #54's mapping keeps). Every wait below is bounded, the way item 202
// requires: a seam that stops firing must fail the case by name, not park the
// package until the go-test timeout.
func TestTerminateWhileTheShellOpens(t *testing.T) {
	// openBarrier returns a session whose shell open parks on release until the
	// test lets it finish, so Terminate lands inside the opening window. With
	// fail, the parked open comes back with the open's own error instead of a
	// live shell.
	openBarrier := func(fail bool) (*Session, chan struct{}, chan struct{}) {
		entered := make(chan struct{})
		release := make(chan struct{})
		sess := &Session{ended: make(chan struct{})}
		sess.openShellFn = func() (shellCloser, io.WriteCloser, *bufio.Reader, error) {
			close(entered)
			<-release
			if fail {
				return nil, nil, nil, openShellFailure
			}
			return &recordingShell{closed: make(chan struct{})}, nopWriteCloser{}, bufio.NewReader(strings.NewReader("")), nil
		}
		return sess, entered, release
	}

	// waitEntered bounds the wait for the hook to fire. If beginExec ever stops
	// calling openShellFn this receive would otherwise block the agent package
	// into the go-test timeout instead of failing the case.
	waitEntered := func(t *testing.T, entered <-chan struct{}) {
		t.Helper()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("the shell-open hook was never reached (beginExec did not call openShellFn)")
		}
	}
	// waitReturned bounds the wait for the released open to hand control back
	// and the operation on it to finish, naming which goroutine stayed behind.
	waitReturned := func(t *testing.T, done <-chan struct{}, who string) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s never returned after the shell open was released", who)
		}
	}

	t.Run("beginExec reports the termination", func(t *testing.T) {
		sess, entered, release := openBarrier(false)
		done := make(chan error, 1)
		errDone := make(chan struct{})
		go func() {
			_, _, err := sess.beginExec()
			done <- err
			close(errDone)
		}()
		waitEntered(t, entered)
		sess.Terminate()
		close(release)
		waitReturned(t, errDone, "beginExec")

		err := <-done
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("beginExec with Terminate landing during the shell open = %v, want ErrTerminated (the termination outranks the interrupt it also marked)", err)
		}
	})

	t.Run("dispatch writes no response line", func(t *testing.T) {
		sess, entered, release := openBarrier(false)
		out := &bytes.Buffer{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sess.dispatch(Request{ID: 1, Op: "exec", Cmd: "echo during-open"}, out)
		}()
		waitEntered(t, entered)
		sess.Terminate()
		close(release)
		waitReturned(t, done, "dispatch")

		if lines := shellOutputLines(out); len(lines) != 0 {
			t.Fatalf("Terminate during the shell open wrote an exec response line, want none: %v", lines)
		}
	})

	// The failure side of the same window: the open parks, Terminate lands, and
	// the released open comes back with the open's own error. Termination was
	// recorded before this command could take its shell, so the command never
	// started - there is no host-side result to report - and it closes as
	// terminated instead of surfacing the open failure.
	t.Run("beginExec reports the termination when the open fails", func(t *testing.T) {
		sess, entered, release := openBarrier(true)
		done := make(chan error, 1)
		errDone := make(chan struct{})
		go func() {
			_, _, err := sess.beginExec()
			done <- err
			close(errDone)
		}()
		waitEntered(t, entered)
		sess.Terminate()
		close(release)
		waitReturned(t, errDone, "beginExec")

		err := <-done
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("beginExec with Terminate landing during a shell open that then failed = %v, want ErrTerminated (no command byte was written, so the open failure is not a started command's own result to report)", err)
		}
	})

	t.Run("dispatch writes no response line when the open fails", func(t *testing.T) {
		sess, entered, release := openBarrier(true)
		out := &bytes.Buffer{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sess.dispatch(Request{ID: 2, Op: "exec", Cmd: "echo during-failed-open"}, out)
		}()
		waitEntered(t, entered)
		sess.Terminate()
		close(release)
		waitReturned(t, done, "dispatch")

		if lines := shellOutputLines(out); len(lines) != 0 {
			t.Fatalf("Terminate with a failed shell open wrote an exec response line, want none: %v", lines)
		}
	})
}

// TestInterruptWhileTheShellOpensIsReturnedByValue pins the return side of
// beginExec's interrupted branch - the Ctrl-C half of the opening window that
// TestTerminateWhileTheShellOpens deliberately leaves to it. The dispatch-level
// guard TestInterruptWhileTheShellOpensIsNotSwallowed honours an interrupt by
// value or by a still-set flag, and with the hook it uses the interrupt lands
// after the install, so rewriting the branch's error escapes it entirely. This
// case parks the open (the interrupt is therefore guaranteed to stand when the
// final critical section reads it) and asserts the value itself: the branch
// must return ErrInterrupted, consume the flag it reports, and drop the shell
// it opened. The dispatch round keeps its one answer line naming the
// interruption (docs/config.md: Ctrl-C gets a response, SIGTERM stays silent),
// which is unchanged behaviour, not a new promise.
func TestInterruptWhileTheShellOpensIsReturnedByValue(t *testing.T) {
	// interruptBarrier parks the shell open until the test releases it. While
	// it is parked s.opening still stands (beginExec raises it before calling
	// the hook and clears it only in the final critical section), so Interrupt
	// lands as an interrupt-during-open instead of racing the install.
	interruptBarrier := func() (*Session, *recordingShell, chan struct{}, chan struct{}) {
		entered := make(chan struct{})
		release := make(chan struct{})
		shell := &recordingShell{closed: make(chan struct{})}
		sess := &Session{ended: make(chan struct{})}
		sess.openShellFn = func() (shellCloser, io.WriteCloser, *bufio.Reader, error) {
			close(entered)
			<-release
			return shell, nopWriteCloser{}, bufio.NewReader(strings.NewReader("")), nil
		}
		return sess, shell, entered, release
	}

	// Every wait below is bounded (item 202) and names the condition that
	// failed, so a missing seam kills the case instead of the package.
	waitEntered := func(t *testing.T, entered <-chan struct{}) {
		t.Helper()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("the shell-open hook was never reached (beginExec did not call openShellFn)")
		}
	}
	waitReturned := func(t *testing.T, done <-chan struct{}, who string) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s never returned after the shell open was released", who)
		}
	}
	waitShellClosed := func(t *testing.T, shell *recordingShell) {
		t.Helper()
		select {
		case <-shell.closed:
		case <-time.After(3 * time.Second):
			t.Fatal("the shell opened around the interrupt was never closed (beginExec installed it instead of dropping it)")
		}
	}

	t.Run("beginExec returns the interrupt by value", func(t *testing.T) {
		sess, shell, entered, release := interruptBarrier()
		done := make(chan error, 1)
		errDone := make(chan struct{})
		go func() {
			_, _, err := sess.beginExec()
			done <- err
			close(errDone)
		}()
		waitEntered(t, entered)
		sess.Interrupt()
		close(release)
		waitReturned(t, errDone, "beginExec")

		err := <-done
		if !errors.Is(err, ErrInterrupted) {
			t.Fatalf("beginExec with an interrupt landing during the shell open = %v, want the ErrInterrupted value itself; the flag fallback in TestInterruptWhileTheShellOpensIsNotSwallowed cannot cover this side, which is why the value is asserted here", err)
		}
		// The flag has to be consumed on the way out: an interrupt left
		// standing would be picked up by the NEXT command's read loop and
		// misreported there, so reporting it by value means the branch also
		// ate it.
		if sess.takeInterrupted() {
			t.Fatal("beginExec reported the interrupt and left the flag standing for a later command to consume")
		}
		waitShellClosed(t, shell)
	})

	t.Run("dispatch answers the interrupted round with its own line", func(t *testing.T) {
		sess, shell, entered, release := interruptBarrier()
		out := &bytes.Buffer{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sess.dispatch(Request{ID: 3, Op: "exec", Cmd: "echo during-interrupt"}, out)
		}()
		waitEntered(t, entered)
		sess.Interrupt()
		close(release)
		waitReturned(t, done, "dispatch")

		// Byte-level forensics instead of shellOutputLines: that helper drops
		// empty elements, so an answer line padded with a blank line still
		// counted as "one line" (3b387655 review, F3-1). The round must emit
		// exactly one JSON record followed by one newline - no blank line
		// before it, after it, or in place of it. json.Unmarshal over the
		// whole buffer would reject trailing text on the same line, but only
		// this split-level check names the offending empty line, which is
		// what a regression that adds one needs to be reported as.
		raw := out.Bytes()
		records := bytes.Split(raw, []byte("\n"))
		if len(records[len(records)-1]) != 0 {
			t.Fatalf("the interrupted round's output does not end with a newline: %q", raw)
		}
		records = records[:len(records)-1]
		if len(records) != 1 {
			empties := 0
			for _, rec := range records {
				if len(bytes.TrimSpace(rec)) == 0 {
					empties++
				}
			}
			t.Fatalf("the interrupted round wrote %d line(s) where exactly one JSON record is allowed (%d empty), raw output %q", len(records), empties, raw)
		}
		if len(bytes.TrimSpace(records[0])) == 0 {
			t.Fatalf("the interrupted round wrote only an empty line, want the answer record: %q", raw)
		}
		var resp response
		if err := json.Unmarshal(records[0], &resp); err != nil {
			t.Fatalf("the interrupted round wrote a line that is not an exec response: %q (%v)", records[0], err)
		}
		// The error text must name the interruption: under a deleted branch
		// the command still runs and a transport-error line of the same count
		// arrives, and only this check tells the two apart.
		if resp.ID != 3 || !resp.Done || resp.Error != msg.ReplInterruptedCmd() {
			t.Fatalf("the interrupted round answered %s, want id=3, done=true, error %q", records[0], msg.ReplInterruptedCmd())
		}
		waitShellClosed(t, shell)
	})
}

// shellOutputLines describes every non-empty line written to out. Unlike the
// transfer responses these carry no per-run temporary paths, so the lines are
// printed as they are and a regression message reads the same every time.
func shellOutputLines(out *bytes.Buffer) []string {
	var lines []string
	for _, raw := range bytes.Split(out.Bytes(), []byte("\n")) {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		lines = append(lines, string(raw))
	}
	return lines
}
