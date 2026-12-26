package agent

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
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

// TestTerminateWhileTheShellOpens covers the one window beginExec leaves after
// the initial check: the signal lands while the shell is opening. Terminate
// stores its flag first and interrupts afterwards, so with an open in flight
// interruptExec marks the command interrupted AND the termination flag stands.
// The final critical section then sees both, and SIGTERM is declared to end the
// session without a response line (docs/config.md), so the termination must
// outrank the interrupt here - the same precedence execWithID's read loop gives
// it. Ctrl-C marks only the interrupt and keeps its answer line
// (TestInterruptWhileTheShellOpensIsNotSwallowed pins that half).
func TestTerminateWhileTheShellOpens(t *testing.T) {
	// openBarrier returns a session whose shell open parks on release until the
	// test lets it finish, so Terminate lands inside the opening window.
	openBarrier := func() (*Session, chan struct{}, chan struct{}) {
		entered := make(chan struct{})
		release := make(chan struct{})
		sess := &Session{ended: make(chan struct{})}
		sess.openShellFn = func() (shellCloser, io.WriteCloser, *bufio.Reader, error) {
			close(entered)
			<-release
			return &recordingShell{closed: make(chan struct{})}, nopWriteCloser{}, bufio.NewReader(strings.NewReader("")), nil
		}
		return sess, entered, release
	}

	t.Run("beginExec reports the termination", func(t *testing.T) {
		sess, entered, release := openBarrier()
		done := make(chan error, 1)
		go func() {
			_, _, err := sess.beginExec()
			done <- err
		}()
		<-entered
		sess.Terminate()
		close(release)

		err := <-done
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("beginExec with Terminate landing during the shell open = %v, want ErrTerminated (the termination outranks the interrupt it also marked)", err)
		}
	})

	t.Run("dispatch writes no response line", func(t *testing.T) {
		sess, entered, release := openBarrier()
		out := &bytes.Buffer{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			sess.dispatch(Request{ID: 1, Op: "exec", Cmd: "echo during-open"}, out)
		}()
		<-entered
		sess.Terminate()
		close(release)
		<-done

		if lines := shellOutputLines(out); len(lines) != 0 {
			t.Fatalf("Terminate during the shell open wrote an exec response line, want none: %v", lines)
		}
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
