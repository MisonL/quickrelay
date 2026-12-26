package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

// terminatedCachedSubsystem returns a session that has finished handling SIGTERM
// while a live SFTP subsystem is still cached, which is the state a transfer
// finds after Connect opened the subsystem up front.
//
// The termination is sequenced, not raced: Terminate stores the flag and runs
// both interrupt paths before it returns, and with no transfer in flight
// interruptTransfer marks nothing. That is the window beginTransfer used to leave
// open on the branch that hands out the cached subsystem.
//
// streams is left nil so Terminate skips its best-effort bye. Without the bye the
// relay never echoes a FrameClose, so recordControlClose cannot interrupt on the
// control goroutine while the caller's transfer is running: an interrupt landing
// there sets the transfer flag and maps the failure to ErrTerminated, which would
// hide the defect behind the answer the test is looking for. A hand-built session
// has no control consumer either, so once Terminate returns the session has no
// interrupt source left and the assertions below are order-independent.
func terminatedCachedSubsystem(t *testing.T, root string) (*Session, *transferMemoryFS, *transferWire) {
	t.Helper()
	client, fs, wire := newTransferTestClient(t, root)
	sess := &Session{sftp: client, ended: make(chan struct{})}
	sess.Terminate()
	return sess, fs, wire
}

// assertSubsystemNotHalfStarted checks that refusing a transfer leaves no
// in-flight state behind: the session is not marked as transferring, no interrupt
// flag is parked for the next transfer to consume, and the cached subsystem
// stays owned by Close instead of being dropped mid-termination.
func assertSubsystemNotHalfStarted(t *testing.T, sess *Session) {
	t.Helper()
	sess.sftpMu.Lock()
	defer sess.sftpMu.Unlock()
	if sess.transferring {
		t.Errorf("refused transfer left the session marked as transferring")
	}
	if sess.transferInterrupted {
		t.Errorf("refused transfer left an interrupt flag for the next transfer to consume")
	}
	if sess.sftp == nil {
		t.Errorf("refused transfer dropped the cached subsystem, which Close owns")
	}
}

// TestTerminateBeforeTransferStarts covers a termination that lands before a
// transfer begins: the interrupt finds nothing in flight, so it aborts nothing,
// and the queued request used to be handed the cached subsystem anyway.
//
// This is a different place from the grace branch PR #56 added in repl.go: that
// one decides what Run reports once an operation has returned, and it never sees
// this case because beginTransfer started the transfer at all. The consequences
// here are a request sent after the operator asked to stop, and its failure
// reported as a transfer error instead of the normal end SIGTERM is declared to
// be (no extra error line, exit code 0).
//
// Each subtest checks the side effects - requests on the wire, files on disk -
// before the error it expects, and reports them with t.Errorf so a later t.Fatalf
// cannot hide them. A refusal can be rewritten to look like the wanted
// ErrTerminated by the error mapping in transfer() without ever un-starting the
// request: a request sent onto the channel the teardown is closing fails as
// teardown debris, and that class is rewritten to the termination under any
// shape of PR #54's narrowing (see the #57 entry in CHANGELOG.md; the combined
// re-check on the #54 head is still open). The side-effect checks are then the
// only ones that still see the request that was sent, so they must run.
func TestTerminateBeforeTransferStarts(t *testing.T) {
	// The subsystem still answers, so on the unfixed branch the download runs to
	// completion and writes the local file after the session was terminated.
	t.Run("pull of a readable file is refused", func(t *testing.T) {
		sess, fs, wire := terminatedCachedSubsystem(t, "/")
		fs.seedFile("/data/file.bin", []byte("payload\n"))
		dst := filepath.Join(t.TempDir(), "pulled.bin")

		err := sess.Pull("/data/file.bin", dst, true)

		if reqs := wire.snapshot(); len(reqs) != 0 {
			t.Errorf("pull sent requests to the host after Terminate: %+v", reqs)
		}
		if _, statErr := os.Stat(dst); statErr == nil {
			t.Errorf("pull wrote a local file after Terminate")
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("pull started after Terminate = %v, want ErrTerminated", err)
		}
		assertSubsystemNotHalfStarted(t, sess)
	})

	// The reported symptom: the transport is already gone, so the request that
	// started after the termination fails on the remote open, and that failure is
	// what the caller had to see.
	t.Run("pull of a missing file is refused", func(t *testing.T) {
		sess, _, wire := terminatedCachedSubsystem(t, "/")
		dst := filepath.Join(t.TempDir(), "pulled.bin")

		err := sess.Pull("/data/gone.bin", dst, true)

		if reqs := wire.snapshot(); len(reqs) != 0 {
			t.Errorf("pull sent requests to the host after Terminate: %+v", reqs)
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("pull started after Terminate = %v, want ErrTerminated", err)
		}
		assertSubsystemNotHalfStarted(t, sess)
	})

	// The upload half of the same branch, with the same shape: on the unfixed
	// path the file lands on the host after the termination was handled.
	t.Run("push is refused", func(t *testing.T) {
		sess, fs, wire := terminatedCachedSubsystem(t, "/")
		local := transferTestSource(t)

		err := sess.Push(local, "/upload.bin", true)

		if reqs := wire.snapshot(); len(reqs) != 0 {
			t.Errorf("push sent requests to the host after Terminate: %+v", reqs)
		}
		if fs.createdAny() {
			t.Errorf("push created a directory on the host after Terminate")
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("push started after Terminate = %v, want ErrTerminated", err)
		}
		assertSubsystemNotHalfStarted(t, sess)
	})

	// Close reaches the same branch through the other flag. Its detach bounds the
	// wait for sftpMu and gives up, so the subsystem stays cached while the
	// session is already closing, which is the state a transfer can find.
	t.Run("closing session refuses before starting", func(t *testing.T) {
		oldTimeout := detachLockTimeout
		detachLockTimeout = 5 * time.Millisecond
		t.Cleanup(func() { detachLockTimeout = oldTimeout })

		client, _, wire := newTransferTestClient(t, "/")
		sess := &Session{sftp: client, ended: make(chan struct{})}
		sess.sftpMu.Lock()
		sess.Close()
		sess.sftpMu.Unlock()

		dst := filepath.Join(t.TempDir(), "pulled.bin")
		err := sess.Pull("/data/gone.bin", dst, true)

		if reqs := wire.snapshot(); len(reqs) != 0 {
			t.Errorf("pull sent requests to the host after Close: %+v", reqs)
		}
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("pull started after Close = %v, want ErrTerminated", err)
		}
		assertSubsystemNotHalfStarted(t, sess)
	})
}

// TestTerminateBeforeTransferWritesNoResponseLine covers the half the operator
// sees. dispatch turns whatever Pull or Push returned into a response line, so a
// transfer that beginTransfer started after the termination reaches the terminal
// as an answer nobody asked for any more: an error line for the request that
// failed on the dead subsystem, and a completion line for the one that succeeded.
// SIGTERM is declared to end the session without either.
func TestTerminateBeforeTransferWritesNoResponseLine(t *testing.T) {
	t.Run("failed pull writes nothing", func(t *testing.T) {
		sess, _, _ := terminatedCachedSubsystem(t, "/")
		dst := filepath.Join(t.TempDir(), "pulled.bin")
		out := &bytes.Buffer{}

		sess.dispatch(Request{ID: 1, Op: "pull", Remote: "/data/gone.bin", Local: dst}, out)

		if lines := transferResponseLines(t, out); len(lines) != 0 {
			t.Fatalf("early Terminate wrote a transfer response line, want none: %v", lines)
		}
	})

	// A pull that would have succeeded leaves a completion line behind, which is
	// the proof that the transfer ran after the session was terminated.
	t.Run("succeeded pull writes nothing", func(t *testing.T) {
		sess, fs, _ := terminatedCachedSubsystem(t, "/")
		fs.seedFile("/data/file.bin", []byte("payload\n"))
		dst := filepath.Join(t.TempDir(), "pulled.bin")
		out := &bytes.Buffer{}

		sess.dispatch(Request{ID: 2, Op: "pull", Remote: "/data/file.bin", Local: dst}, out)

		if lines := transferResponseLines(t, out); len(lines) != 0 {
			t.Fatalf("early Terminate wrote a transfer response line, want none: %v", lines)
		}
	})

	t.Run("push writes nothing", func(t *testing.T) {
		sess, _, _ := terminatedCachedSubsystem(t, "/")
		local := transferTestSource(t)
		out := &bytes.Buffer{}

		sess.dispatch(Request{ID: 3, Op: "push", Remote: "/upload.bin", Local: local}, out)

		if lines := transferResponseLines(t, out); len(lines) != 0 {
			t.Fatalf("early Terminate wrote a transfer response line, want none: %v", lines)
		}
	})
}

// TestTransferKeepsOwnFailureUnderLateTerminate pins why transfer() maps an
// interrupt-flagged failure to a termination but never a plain one. Terminate
// stores its flag first and interrupts afterwards, so a request can fail on its
// own - a missing remote path, a refused target, a host that answers with an
// error - between those two steps, and by the time the interrupt runs the request
// has already ended and cleared the in-flight flag. That failure is the operator's
// only report of what went wrong, and it has nothing to do with the signal.
// Swallowing it because the flag is set would leave a silent end on a real error.
func TestTransferKeepsOwnFailureUnderLateTerminate(t *testing.T) {
	client, _, _ := newTransferTestClient(t, "/")
	sess := &Session{sftp: client, ended: make(chan struct{})}

	ownFailure := errors.New("remote open failed")
	err := sess.transfer(func(*sftp.Client) error {
		sess.terminated.Store(true)
		return ownFailure
	})
	sess.Interrupt()

	sess.sftpMu.Lock()
	marked := sess.transferInterrupted
	sess.sftpMu.Unlock()
	if marked {
		t.Fatalf("the interrupt after the transfer ended still marked it interrupted, so the ordering this test pins no longer exists")
	}
	if !errors.Is(err, ownFailure) {
		t.Fatalf("failure of a finished transfer under a late terminate = %v, want the request's own failure %v", err, ownFailure)
	}
}

// TestRefusedTransferLeavesNothingForInterruptToMark pins where the check sits,
// not just that it exists: the refusal happens before the in-flight flag is
// raised. transfer() is beginTransfer, the operation, and endTransfer in that
// order, and the control goroutine can press Interrupt between any two of them.
// An interrupt landing after the refusal must therefore still find the session
// idle. If the check ran after transferring was raised, the refusal would leave
// the flag up, and that interrupt would mark a transfer that never started, drop
// the cached subsystem Close still owns, and hand the next transfer a re-open
// for no reason - the same half-started state this fix set out to remove.
//
// Running the three steps here in that order reproduces the interleaving
// deterministically, without a hook in the product code: the interrupt arrives
// exactly where a second goroutine can place it in the real call sequence.
func TestRefusedTransferLeavesNothingForInterruptToMark(t *testing.T) {
	sess, _, _ := terminatedCachedSubsystem(t, "/")

	p, err := sess.beginTransfer()
	if !errors.Is(err, ErrTerminated) {
		t.Fatalf("beginTransfer after Terminate = %v, want ErrTerminated", err)
	}
	if p != nil {
		t.Fatalf("refused transfer was handed a subsystem to run on: %p", p)
	}
	// transfer() calls endTransfer whether the operation ran or not; this is
	// the interrupt that lands between the refusal and that cleanup.
	sess.Interrupt()
	was := sess.endTransfer()
	if was {
		t.Fatalf("an interrupt after the refusal marked a transfer that never started")
	}
	assertSubsystemNotHalfStarted(t, sess)
}

// transferResponseLines describes every push or pull response line written to out
// as a request id, an op and an error text. The paths a response carries stay out
// of the description: they name per-run temporary directories, and a regression
// message has to read the same every time it fires.
func transferResponseLines(t *testing.T, out *bytes.Buffer) []string {
	t.Helper()
	var lines []string
	for _, raw := range bytes.Split(out.Bytes(), []byte("\n")) {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var resp response
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatalf("response line is not JSON: %s", raw)
		}
		if resp.Op != "pull" && resp.Op != "push" {
			continue
		}
		lines = append(lines, fmt.Sprintf(`{"id":%d,"op":%q,"error":%q}`, resp.ID, resp.Op, resp.Error))
	}
	return lines
}
