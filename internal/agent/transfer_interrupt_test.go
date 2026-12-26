//go:build !windows

package agent

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// sinkFIFO creates a named pipe with no writer. A pull from it wedges the host
// inside the blocking open(2) of the FIFO, so the agent's open request never
// gets a reply and the REPL is stuck inside the transfer.
func sinkFIFO(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sink.fifo")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	return p
}

// releaseFIFO pairs with the host's blocked read-only open on cleanup so a
// failed test tears the session down instead of deadlocking in Close.
func releaseFIFO(t *testing.T, path string) {
	t.Cleanup(func() {
		w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = w.Close()
		}
	})
}

func bigLocalFile(t *testing.T) (string, []byte) {
	t.Helper()
	data := bytes.Repeat([]byte("0123456789abcdef"), 64*1024) // 1 MiB
	p := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write local file: %v", err)
	}
	return p, data
}

func waitForOutput(t *testing.T, out *syncBuffer, substr string, within time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		s := out.String()
		if strings.Contains(s, substr) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("output missing %q after %s:\n%s", substr, within, s)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestInterruptStopsBlockedTransfer covers Ctrl-C during a transfer: a pull
// stuck on an unresponsive host is aborted and reported, and the session stays
// usable, with the next transfer re-opening the SFTP subsystem.
func TestInterruptStopsBlockedTransfer(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	fifo := sinkFIFO(t)
	releaseFIFO(t, fifo)
	local, data := bigLocalFile(t)
	dst := filepath.Join(t.TempDir(), "pulled.bin")
	out := &syncBuffer{}
	pr, pw := io.Pipe()
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, out) }()

	go func() { _, _ = io.WriteString(pw, "pull "+fifo+" "+dst+"\n") }()

	// Retry the interrupt until the wedged transfer reports: the call is a
	// no-op before the transfer is in flight.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "当前传输已中断") {
		if time.Now().After(deadline) {
			t.Fatalf("interrupt did not abort the blocked transfer:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
		sess.Interrupt()
	}

	// A later push must work: the interrupted transfer left the SFTP client
	// closed and the next transfer re-opens it.
	pushDst := filepath.Join(t.TempDir(), "out.bin")
	go func() { _, _ = io.WriteString(pw, "push "+local+" "+pushDst+"\n") }()
	waitForOutput(t, out, pushDst, 5*time.Second)
	waitForOutput(t, out, `"done":true`, 5*time.Second)
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, pushDst) {
			if strings.Contains(line, `"error"`) {
				t.Fatalf("push after interrupt failed: %s", line)
			}
			break
		}
	}
	got, err := os.ReadFile(pushDst)
	if err != nil {
		t.Fatalf("read pushed file: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("pushed file = %d bytes, want %d", len(got), len(data))
	}

	go func() { _, _ = io.WriteString(pw, "exec echo after-transfer-interrupt\n") }()
	waitForOutput(t, out, "after-transfer-interrupt", 5*time.Second)
	_, _ = io.WriteString(pw, "quit\n")
	_ = pw.Close()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run after quit = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not finish after quit")
	}
}

// TestTerminateStopsBlockedTransfer covers SIGTERM during a transfer:
// Terminate must unblock the wedged pull so Run returns ErrTerminated instead
// of hanging until the process is killed.
//
// The transfer has to be observably wedged before Terminate runs. Terminate
// sends its bye first (Session.Terminate), and the relay answers that bye with
// FrameClose("agent-quit"), which recordControlClose records as a session error
// and turns into endSession. If the REPL has not taken the pull line by then,
// Run wakes on s.ended and consumes the line in the session-ended branch
// (Session.Run), whose takeSessionErr check has no terminated guard, so the bye
// echo outranks the termination and Run returns SessionClosedError instead of
// ErrTerminated. Waiting for the wedged state makes that branch unreachable:
// while a transfer is in flight Run is inside handleLine, so after the
// interrupt it returns through the branch that checks terminated first.
func TestTerminateStopsBlockedTransfer(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	fifo := sinkFIFO(t)
	releaseFIFO(t, fifo)
	dst := filepath.Join(t.TempDir(), "pulled.bin")
	out := &syncBuffer{}
	pr, pw := io.Pipe()
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, out) }()
	t.Cleanup(func() { _ = pw.Close() })

	go func() { _, _ = io.WriteString(pw, "pull "+fifo+" "+dst+"\n") }()

	// One shared 10 s budget covers both test-side waits: the wedge-point poll
	// below and the watchdog for Run after Terminate. Terminate's own
	// synchronous path is bounded product-side instead (sendBye carries a 2 s
	// context deadline); it does not draw from this budget.
	deadline := time.Now().Add(10 * time.Second)
	waitTransferWedged(t, sess, dst, deadline)
	// One Terminate is enough now that the wedge is established first: the old
	// loop retried every 50 ms only to cover the case where the call landed
	// before the transfer existed.
	sess.Terminate()

	select {
	case err := <-runErr:
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("Run after Terminate = %v, want ErrTerminated", err)
		}
		if strings.Contains(out.String(), `"op":"pull"`) {
			t.Fatalf("SIGTERM wrote a failure line for the transfer:\n%s", out.String())
		}
	case <-time.After(time.Until(deadline)):
		t.Fatalf("Terminate did not stop the blocked transfer:\n%s", out.String())
	}
}

// TestRelayCloseMidTransferStillReports pins the session-ends-without-terminate
// shapes (the relay ending the session reaches the agent through
// recordControlClose, the same site the bye echo uses): a wedged pull must
// still get its failure line, and Run must not report ErrTerminated. The
// transfer error mapping ranks terminated above the channel error, and
// terminated is only ever set by Terminate, so none of this ends up swallowed
// here - whichever side of the interrupt-flag race the close lands on, dispatch
// writes the pull response.
func TestRelayCloseMidTransferStillReports(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	fifo := sinkFIFO(t)
	releaseFIFO(t, fifo)
	dst := filepath.Join(t.TempDir(), "pulled.bin")
	out := &syncBuffer{}
	pr, pw := io.Pipe()
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, out) }()
	t.Cleanup(func() { _ = pw.Close() })

	go func() { _, _ = io.WriteString(pw, "pull "+fifo+" "+dst+"\n") }()
	deadline := time.Now().Add(10 * time.Second)
	waitTransferWedged(t, sess, dst, deadline)

	if err := rig.store.Close(hostSessionID(t, rig), "operator-end"); err != nil {
		t.Fatalf("relay Close: %v", err)
	}
	select {
	case err := <-runErr:
		if errors.Is(err, ErrTerminated) {
			t.Fatalf("relay close (no termination) reported ErrTerminated: %v", err)
		}
		var closed *SessionClosedError
		if !errors.As(err, &closed) {
			t.Fatalf("Run after relay close = %v, want SessionClosedError", err)
		}
	case <-time.After(time.Until(deadline)):
		t.Fatalf("relay close did not end the wedged transfer:\n%s", out.String())
	}
	if !strings.Contains(out.String(), `"op":"pull"`) {
		t.Fatalf("relay close mid-transfer swallowed the pull failure line:\n%s", out.String())
	}
}

// TestTransportDeathMidTransferStillReports pins the disconnect shape: with no
// writer on the FIFO the pull is wedged when the transport itself dies
// (Session.streams closed, as after a relay restart or network loss). The
// in-flight request fails on the dead transport; nothing set terminated, so
// the failure line must come through - with its exact wording left to whoever
// wins the interrupt-flag race, which this test deliberately does not pin.
func TestTransportDeathMidTransferStillReports(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)
	fifo := sinkFIFO(t)
	releaseFIFO(t, fifo)
	dst := filepath.Join(t.TempDir(), "pulled.bin")
	out := &syncBuffer{}
	pr, pw := io.Pipe()
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, out) }()
	t.Cleanup(func() { _ = pw.Close() })

	go func() { _, _ = io.WriteString(pw, "pull "+fifo+" "+dst+"\n") }()
	deadline := time.Now().Add(10 * time.Second)
	waitTransferWedged(t, sess, dst, deadline)

	sess.streams.Close()

	if !strings.Contains(waitForOutput(t, out, `"op":"pull"`, time.Until(deadline)), `"error"`) {
		t.Fatalf("transport death produced no pull error line:\n%s", out.String())
	}
	select {
	case err := <-runErr:
		if errors.Is(err, ErrTerminated) {
			t.Fatalf("transport death (no termination) reported ErrTerminated: %v", err)
		}
	case <-time.After(time.Until(deadline)):
		t.Fatalf("Run did not return after the transport died:\n%s", out.String())
	}
}

// waitTransferWedged blocks until the session observably sits inside a
// transfer that only this test's next move can end, so a termination
// afterwards lands on a wedged transfer instead of racing the REPL's read of
// the input line.
//
// The observation is exactly four facts, and the claim stops there: the pull
// line has been dispatched and its transfer started (Session.transferring is
// set only by beginTransfer, which the pull reaches after Run takes the
// line), the subsystem client is installed (Session.sftp is non-nil), and no
// local artifact exists yet. The two session fields are read under one sftpMu
// section; the artifact check runs after the unlock. Nothing here identifies
// where inside the transfer the pull is parked: PullWithOptions issues the
// remote open as its first call before touching the local filesystem, and on
// the host side each transfer first passes the two-phase audit handshake and
// the subsystem-context cancellation check (SFTPSubsystem in
// internal/host/sftp.go), so "request not on the wire yet" and "waiting on
// the remote open" satisfy the very same observation. The installed-client
// check keeps this comment honest with the state machine - it is a
// consistency guardrail, not the timing teeth of the cases.
//
// What makes the state a wedge is the fixture, not the observation: with no
// writer on the FIFO the transfer cannot complete on its own, and nothing in
// these tests interrupts it before the next move (the chain is live and the
// rig's session/token TTLs are a minute), so once observed it persists.
//
// deadline is shared with the caller's post-action waits, and the budget is
// spent honestly: the timeout is judged before the success condition, and the
// lock is taken with TryLock polling instead of a blocking Lock, so a held
// sftpMu cannot stretch the case past the deadline (a blocking wait would
// simply sleep through it and still pass).
func waitTransferWedged(t *testing.T, sess *Session, dst string, deadline time.Time) {
	t.Helper()
	var (
		inFlight  bool
		installed bool
		statErr   error
	)
	for {
		if !time.Now().Before(deadline) {
			t.Fatalf("pull never reached the wedged transfer state within the shared deadline: in flight %v, subsystem installed %v, stat %s = %v", inFlight, installed, dst, statErr)
		}
		if !sess.sftpMu.TryLock() {
			time.Sleep(time.Millisecond)
			continue
		}
		inFlight = sess.transferring
		installed = sess.sftp != nil
		sess.sftpMu.Unlock()
		_, statErr = os.Stat(dst)
		if inFlight && installed && errors.Is(statErr, os.ErrNotExist) {
			return
		}
		time.Sleep(time.Millisecond)
	}
}
