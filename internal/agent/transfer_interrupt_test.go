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

	waitTransferWedged(t, sess, dst)
	// One Terminate is enough now that the wedge is established first: the old
	// loop retried every 50 ms only to cover the case where the call landed
	// before the transfer existed. The 10 s bound stays as a watchdog for a
	// termination that genuinely fails to unblock the transfer.
	sess.Terminate()

	select {
	case err := <-runErr:
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("Run after Terminate = %v, want ErrTerminated", err)
		}
		if strings.Contains(out.String(), `"op":"pull"`) {
			t.Fatalf("SIGTERM wrote a failure line for the transfer:\n%s", out.String())
		}
	case <-time.After(10 * time.Second):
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
	waitTransferWedged(t, sess, dst)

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
	case <-time.After(10 * time.Second):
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
	waitTransferWedged(t, sess, dst)

	sess.streams.Close()

	if !strings.Contains(waitForOutput(t, out, `"op":"pull"`, 10*time.Second), `"error"`) {
		t.Fatalf("transport death produced no pull error line:\n%s", out.String())
	}
	select {
	case err := <-runErr:
		if errors.Is(err, ErrTerminated) {
			t.Fatalf("transport death (no termination) reported ErrTerminated: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("Run did not return after the transport died:\n%s", out.String())
	}
}

// waitTransferWedged blocks until the session is observably inside a transfer
// that cannot complete, so a termination afterwards lands on a wedged transfer
// instead of racing the REPL's read of the input line.
//
// Three facts are read under one sftpMu section. Session.transferring is set by
// beginTransfer, which the pull reaches only after Run has taken the line. A
// non-nil Session.sftp means the subsystem is installed - Connect opens one up
// front, and on the re-open path beginTransfer stores it only after
// openSFTP returned - so the observation excludes the window where
// beginTransfer itself is still waiting on the subsystem open, the one place
// the pull could park before it holds a client. And PullWithOptions issues the
// remote open as its first call before touching the local filesystem, so a
// still-missing dst pins the wedge to that open once the pull is past
// beginTransfer; the only remaining slack is the unblocked path between the
// two, where a termination closes the installed subsystem and the open fails
// on a closed client, which transfer still maps to ErrTerminated. With no
// writer on the FIFO the host stays inside open(2); nothing interrupts the
// transfer before this test calls Terminate (the chain is live and the rig's
// session/token TTLs are a minute), so once the state is observed it holds
// until the termination.
func waitTransferWedged(t *testing.T, sess *Session, dst string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		sess.sftpMu.Lock()
		inFlight := sess.transferring
		subsystemInstalled := sess.sftp != nil
		sess.sftpMu.Unlock()
		_, statErr := os.Stat(dst)
		if inFlight && subsystemInstalled && errors.Is(statErr, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pull never reached the wedged transfer state: in flight %v, subsystem installed %v, stat %s = %v", inFlight, subsystemInstalled, dst, statErr)
		}
		time.Sleep(time.Millisecond)
	}
}
