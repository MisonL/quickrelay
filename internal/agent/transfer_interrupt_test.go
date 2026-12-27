//go:build !windows

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/proto"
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

// TestLateTerminateKeepsOwnTransferFailure pins the half the termination
// precedence must not reach: a request that failed on its own terms keeps its
// own error even when the termination flag lands before transfer() reads it.
//
// The two subtests take the two own-failure shapes the transfer layer really
// produces (probed on the live chain, not invented here): a refused overwrite,
// where the subsystem answered normally and PullWithOptions stopped on the local
// target, and a missing local source, where the failure is the local
// filesystem's own *os.PathError. Neither is channel debris.
//
// The flag is raised inside the operation because that is the narrowest faithful
// expression of the window: Terminate stores it first and runs its interrupt
// step afterwards (with a best-effort bye in between), so a request can finish
// failing - and endTransfer can clear the in-flight mark - while Terminate is
// still on its way to interruptTransfer. By the time that step runs there is
// nothing to mark, and the failure the operator needs is the request's own. A
// mapping that reads only the flag cannot tell this apart from a teardown; it is
// what this case fails on until the mapping also asks whether the teardown
// actually caught the transfer, or the error carries teardown structure.
func TestLateTerminateKeepsOwnTransferFailure(t *testing.T) {
	t.Run("refused overwrite keeps its own error", func(t *testing.T) {
		sess := connectChain(t, startChain(t))
		remote := filepath.Join(t.TempDir(), "source.bin")
		if err := os.WriteFile(remote, []byte("payload\n"), 0o600); err != nil {
			t.Fatalf("write remote fixture: %v", err)
		}
		dst := filepath.Join(t.TempDir(), "already-there.bin")
		if err := os.WriteFile(dst, []byte("old\n"), 0o600); err != nil {
			t.Fatalf("write local fixture: %v", err)
		}

		var own error
		err := sess.transfer(func(c *sftp.Client) error {
			own = PullWithOptions(c, remote, dst, TransferOptions{})
			sess.terminated.Store(true)
			return own
		})

		if !errors.Is(own, ErrTargetExists) {
			t.Fatalf("fixture did not produce the refused-overwrite failure it claims to pin: %v", own)
		}
		if errors.Is(err, ErrTerminated) {
			t.Fatalf("a terminate that arrived after the request failed swallowed the operator's own failure: got %v, want %v", err, own)
		}
		if !errors.Is(err, own) {
			t.Fatalf("late terminate rewrote the transfer's own failure: got %v, want %v", err, own)
		}
	})

	t.Run("missing local source keeps its own error", func(t *testing.T) {
		sess := connectChain(t, startChain(t))
		missing := filepath.Join(t.TempDir(), "no-such-local.bin")

		var own error
		err := sess.transfer(func(c *sftp.Client) error {
			own = PushWithOptions(c, missing, "/tmp/whatever.bin", TransferOptions{})
			sess.terminated.Store(true)
			return own
		})

		if !errors.Is(own, fs.ErrNotExist) {
			t.Fatalf("fixture did not produce the local-source failure it claims to pin: %v", own)
		}
		if errors.Is(err, ErrTerminated) {
			t.Fatalf("a terminate that arrived after the request failed swallowed the operator's own failure: got %v, want %v", err, own)
		}
		if !errors.Is(err, own) {
			t.Fatalf("late terminate rewrote the transfer's own failure: got %v, want %v", err, own)
		}
	})

	t.Run("own failure survives a termination that caught the transfer", func(t *testing.T) {
		// This is the branch where the two signals disagree: Terminate began while
		// the transfer was in flight, so the in-flight record is set, and the bye
		// is held in the exit path so the interrupt step has not run yet. The
		// request then completes with a verdict the peer and the local filesystem
		// actually gave - the refused overwrite - and that verdict is what the
		// operator has to see. Without the own-failure guard this shape is the one
		// the in-flight record swallows.
		rig := startChain(t)
		live := connectChain(t, rig)
		remote := filepath.Join(t.TempDir(), "payload.bin")
		if err := os.WriteFile(remote, []byte("payload\n"), 0o600); err != nil {
			t.Fatalf("write remote fixture: %v", err)
		}
		dst := filepath.Join(t.TempDir(), "already-there.bin")
		if err := os.WriteFile(dst, []byte("old\n"), 0o600); err != nil {
			t.Fatalf("write local fixture: %v", err)
		}

		fc := &parkedControlConn{entered: make(chan struct{}), release: make(chan struct{})}
		sess := &Session{client: live.client, streams: proto.NewDispatch(fc), ended: make(chan struct{})}
		sess.sftpMu.Lock()
		sess.sftp = live.sftp
		sess.sftpMu.Unlock()
		t.Cleanup(func() {
			fc.letByeFinish()
			sess.sftpMu.Lock()
			sess.sftp = nil
			sess.sftpMu.Unlock()
		})

		started := make(chan struct{})
		proceed := make(chan struct{})
		var own error
		done := make(chan error, 1)
		go func() {
			done <- sess.transfer(func(c *sftp.Client) error {
				close(started)
				<-proceed
				own = PullWithOptions(c, remote, dst, TransferOptions{})
				return own
			})
		}()
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatalf("the transfer never entered its operation")
		}

		terminated := make(chan struct{})
		go func() {
			sess.Terminate()
			close(terminated)
		}()
		select {
		case <-fc.entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("Terminate never reached its bye write")
		}
		sess.sftpMu.Lock()
		caught := sess.terminateCaughtTransfer.Load()
		sess.sftpMu.Unlock()
		if !caught {
			t.Fatalf("Terminate did not record the in-flight transfer, so this case no longer pins the disagreement")
		}

		close(proceed)
		var err error
		select {
		case err = <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("the transfer did not finish after it was released")
		}
		fc.letByeFinish()
		select {
		case <-terminated:
		case <-time.After(5 * time.Second):
			t.Fatalf("Terminate never finished")
		}

		if !errors.Is(own, ErrTargetExists) {
			t.Fatalf("fixture did not produce the refused-overwrite verdict this case pins: %v", own)
		}
		if !errors.Is(err, own) {
			t.Fatalf("a termination that caught the transfer swallowed its own verdict: got %v, want %v", err, own)
		}
	})
}

// parkedControlConn is a relay connection that reports the moment the exit path
// starts writing a frame and then holds it, so a test can keep Terminate parked
// between raising the termination flag and reaching its interrupt step.
type parkedControlConn struct {
	entered     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
	mu          sync.Mutex
	parked      bool
}

// letByeFinish releases the parked write; safe to call from both the test body
// and a cleanup.
func (c *parkedControlConn) letByeFinish() { c.releaseOnce.Do(func() { close(c.release) }) }

func (c *parkedControlConn) ReadFrame(ctx context.Context) (proto.Frame, error) {
	<-ctx.Done()
	return proto.Frame{}, ctx.Err()
}

func (c *parkedControlConn) WriteFrame(ctx context.Context, f proto.Frame) error {
	c.mu.Lock()
	if !c.parked {
		c.parked = true
		close(c.entered)
	}
	c.mu.Unlock()
	select {
	case <-c.release:
		return errors.New("parked control write released")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *parkedControlConn) Close(string) error { return nil }

// sendPacketFailureShape is the value pkg/sftp hands back when a request's packet
// could not be written because the channel was already gone: module
// packet.go:350-351 returns fmt.Errorf("failed to send packet: %w", err) from
// sendPacket, which (*conn).sendPacket (conn.go:32-37) reaches after taking the
// connection lock, while the close is landing. It is the
// sibling of the broadcast value the same teardown produces, and unlike that one it
// carries no classifiable structure - the residual recorded in CHANGELOG.md.
func sendPacketFailureShape() error { return fmt.Errorf("failed to send packet: %w", io.EOF) }

// isTeardownWreckage reports whether err is one of the two ways the library surfaces
// the teardown of the subsystem channel an in-flight request was waiting on: the
// broadcast connection-lost value (conn.go:218-223 connectionLostError) or a failed
// packet write (sendPacketFailureShape above). Which of the two a real teardown
// produces depends on whether the write landed before the channel closed, and under
// load it can be either - the two preconditions in this file used to demand the
// first one only and went red on a loaded machine. Nothing here is a classification
// the product makes: transfer() only recognises the first shape, and the cases that
// accept the second one assert that it is not mapped.
func isTeardownWreckage(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sftp.ErrSSHFxConnectionLost) {
		return true
	}
	return strings.HasPrefix(err.Error(), "failed to send packet: ")
}

// TestTerminateDuringInFlightMapsEvenUnmarked pins the other half: the in-flight
// request dies on the torn-down subsystem *before* the interrupt step ever marks it,
// so the interrupt flag cannot be what carries the mapping. The history behind that
// shape is run 51813836058 with its check job 160184773119, both attempt 1 - the run
// has since been re-run, and the default /jobs view answers with attempt 2's ids
// (check 160192983615, windows 160192983259), so reaching that pair needs
// /actions/runs/51813836058/attempts/1/jobs. What went red there was not this case
// but TestTerminateStopsBlockedTransfer, which printed the value this case pins: the
// broadcast "connection lost: EOF". This case arrived with
// b05c1327e912e0eb43e04570527458e2285d49af, after that run's head
// 1bb1235e6b281c7d6e593b32998cb44313e41eab.
//
// The interleaving is sequenced rather than raced. Terminate is parked inside
// its best-effort bye, which is after the flag and the in-flight latch and
// before interruptTransfer; while it is parked the test closes the subsystem's
// own SSH session, which is what the real bye does from the other side. The
// request then fails with the value the library broadcasts for a lost channel
// ("connection lost: EOF"), transfer() returns, and only then is Terminate
// released - so interruptTransfer runs against a transfer that has already
// ended and the flag stays clear, which the test asserts rather than assumes.
func TestTerminateDuringInFlightMapsEvenUnmarked(t *testing.T) {
	rig := startChain(t)
	live := connectChain(t, rig)
	fifo := sinkFIFO(t)
	releaseFIFO(t, fifo)
	dst := filepath.Join(t.TempDir(), "pulled.bin")

	// A session of the test's own, on the chain's live SSH connection: its
	// control channel is the parking double from the start, because swapping
	// Session.streams under a connected session races with the control
	// goroutine Connect leaves running on the old one.
	fc := &parkedControlConn{entered: make(chan struct{}), release: make(chan struct{})}
	sess := &Session{client: live.client, streams: proto.NewDispatch(fc), ended: make(chan struct{})}
	t.Cleanup(func() {
		fc.letByeFinish()
		sess.sftpMu.Lock()
		cl, ss := sess.sftp, sess.sftpSess
		sess.sftp, sess.sftpSess = nil, nil
		sess.sftpMu.Unlock()
		if ss != nil {
			_ = ss.Close()
		}
		if cl != nil {
			_ = cl.Close()
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	raw := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- sess.transfer(func(c *sftp.Client) error {
			err := PullWithOptions(c, fifo, dst, TransferOptions{})
			raw <- err
			return err
		})
	}()
	waitTransferWedged(t, sess, dst, deadline)

	terminated := make(chan struct{})
	go func() {
		sess.Terminate()
		close(terminated)
	}()
	select {
	case <-fc.entered:
	case <-time.After(time.Until(deadline)):
		t.Fatalf("Terminate never reached its bye write")
	}

	sess.sftpMu.Lock()
	subsystem := sess.sftpSess
	sess.sftpMu.Unlock()
	if subsystem == nil {
		t.Fatalf("the wedged transfer lost its subsystem before the test could close it")
	}
	if err := subsystem.Close(); err != nil {
		t.Fatalf("close the subsystem session: %v", err)
	}

	var own error
	select {
	case own = <-raw:
	case <-time.After(time.Until(deadline)):
		t.Fatalf("closing the subsystem did not fail the in-flight request")
	}
	// The teardown has to surface as teardown, not as some unrelated failure: either
	// of the two shapes the library produces for it (see isTeardownWreckage). Which
	// one arrives depends on whether the request's packet was written before the
	// channel closed, and this case does not depend on it - Terminate ran, so the
	// in-flight record is set and either shape maps.
	if !isTeardownWreckage(own) {
		t.Fatalf("in-flight failure is not a teardown shape this case pins: %T %v", own, own)
	}
	if transferOwnFailure(own) {
		t.Fatalf("the teardown failure is classified as the request's own, so this case no longer pins the unmarked shape: %v", own)
	}
	var err error
	select {
	case err = <-done:
	case <-time.After(time.Until(deadline)):
		t.Fatalf("transfer did not return after its subsystem died")
	}

	fc.letByeFinish()
	select {
	case <-terminated:
	case <-time.After(5 * time.Second):
		t.Fatalf("Terminate never finished after the bye write was released")
	}

	sess.sftpMu.Lock()
	marked := sess.transferInterrupted
	inFlight := sess.transferring
	caught := sess.terminateCaughtTransfer.Load()
	sess.sftpMu.Unlock()
	if !caught {
		t.Fatalf("Terminate left no in-flight record, so this run cannot say which signal mapped the failure")
	}
	if marked {
		t.Fatalf("this run did not exercise the unmarked shape: the interrupt step still marked the finished transfer")
	}
	if inFlight {
		t.Fatalf("the finished transfer left the session marked as in flight")
	}
	if !errors.Is(err, ErrTerminated) {
		t.Fatalf("unmarked teardown failure under Terminate = %v, want ErrTerminated", err)
	}
}

// TestTerminateDuringSubsystemOpenMapsEvenNonDebris covers the third signal: the
// signal caught the transfer while it was in flight, but the error carries none
// of the connection-lost structure - the request never reached the peer, it
// failed when the subsystem open ran on a transport the exit had already killed.
// The real string for that value is 「agent: 启动 SFTP 子系统失败：EOF」, which is
// neither the module's connection-lost broadcast nor one of the filesystem
// verdicts, so only the in-flight record can carry the mapping here.
//
// openSFTPFn sequences the interleaving instead of racing it: the hook reports
// the moment beginTransfer has raised the in-flight mark, waits for the test, and
// then runs the real openSFTP against a client the test has just closed.
func TestTerminateDuringSubsystemOpenMapsEvenNonDebris(t *testing.T) {
	rig := startChain(t)
	live := connectChain(t, rig)

	fc := &parkedControlConn{entered: make(chan struct{}), release: make(chan struct{})}
	sess := &Session{client: live.client, streams: proto.NewDispatch(fc), ended: make(chan struct{})}
	entered := make(chan struct{})
	release := make(chan struct{})
	var openErr error
	sess.openSFTPFn = func() (*sftp.Client, *ssh.Session, error) {
		close(entered)
		<-release
		cl, ss, err := openSFTP(sess.client)
		openErr = err
		return cl, ss, err
	}
	t.Cleanup(func() {
		fc.letByeFinish()
		closeSafe(release)
	})

	done := make(chan error, 1)
	go func() {
		done <- sess.transfer(func(*sftp.Client) error { return nil })
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("beginTransfer never reached the subsystem open")
	}

	terminated := make(chan struct{})
	go func() {
		sess.Terminate()
		close(terminated)
	}()
	select {
	case <-fc.entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("Terminate never reached its bye write")
	}

	// The transport the deferred open will use is gone by the time it runs, so the
	// failure is the open's own, not a torn-down request.
	if err := live.client.Close(); err != nil {
		t.Fatalf("close the chain client: %v", err)
	}
	close(release)

	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("transfer did not return after the subsystem open failed")
	}
	fc.letByeFinish()
	select {
	case <-terminated:
	case <-time.After(5 * time.Second):
		t.Fatalf("Terminate never finished")
	}

	if openErr == nil {
		t.Fatalf("the open on a closed transport unexpectedly succeeded")
	}
	if errors.Is(openErr, sftp.ErrSSHFxConnectionLost) {
		t.Fatalf("the open failure carries the connection-lost class, so this case no longer pins the in-flight record: %v", openErr)
	}
	if transferOwnFailure(openErr) {
		t.Fatalf("the open failure is classified as the request's own, so this case no longer pins the in-flight record: %v", openErr)
	}
	if !errors.Is(err, ErrTerminated) {
		t.Fatalf("non-debris open failure under a termination that caught the transfer = %v, want ErrTerminated (open error %v)", err, openErr)
	}
}

// TestTerminateBeforeTransferStartsNonDebrisReportsTerminated covers the fourth
// signal: the transfer started after the termination had already begun, so no
// in-flight record exists to catch it, and its failure is again one the operator
// queued behind a SIGTERM and should not have to read as a transfer error.
func TestTerminateBeforeTransferStartsNonDebrisReportsTerminated(t *testing.T) {
	rig := startChain(t)
	live := connectChain(t, rig)

	sess := &Session{client: live.client, ended: make(chan struct{})}
	if err := live.client.Close(); err != nil {
		t.Fatalf("close the chain client: %v", err)
	}
	sess.Terminate()

	err := sess.transfer(func(*sftp.Client) error { return nil })
	if !errors.Is(err, ErrTerminated) {
		t.Fatalf("transfer started after Terminate on a dead transport = %v, want ErrTerminated", err)
	}
	if errors.Is(err, sftp.ErrSSHFxConnectionLost) {
		t.Fatalf("the refused transfer surfaced the connection-lost class instead: %v", err)
	}
}

// TestTerminateTornDownSubsystemReportsTerminatedWithoutLatch pins the structural
// signal on its own, with the in-flight record provably clear. The request is
// already on the wire, waiting on the host's blocked open of the FIFO, when the
// flag goes up and the subsystem channel is closed under it - the failure then
// carries the value the library broadcasts for a lost channel ("connection lost:
// EOF"), and it is not one of the peer's own verdicts. Nothing recorded this
// transfer as caught by a termination, so the record cannot be what maps it; the
// class is, which is what dropping that clause turns red here.
//
// Whether the torn-down channel answers with the broadcast value or with a failed
// packet write depends on the scheduler, so the case branches on the shape it got
// and asserts the matching consequence; the class signal itself is also pinned
// without any timing at all by TestTerminationClassificationOfTeardownShapes.
//
// Ordering matters for the case to survive either sibling: the transfer starts
// before the flag, so no beginTransfer refusal can take this path away from it.
func TestTerminateTornDownSubsystemReportsTerminatedWithoutLatch(t *testing.T) {
	rig := startChain(t)
	live := connectChain(t, rig)
	fifo := sinkFIFO(t)
	releaseFIFO(t, fifo)
	dst := filepath.Join(t.TempDir(), "pulled.bin")

	sess := &Session{client: live.client, ended: make(chan struct{})}
	live.sftpMu.Lock()
	sftpClient, sftpSession := live.sftp, live.sftpSess
	live.sftpMu.Unlock()
	sess.sftpMu.Lock()
	sess.sftp, sess.sftpSess = sftpClient, sftpSession
	sess.sftpMu.Unlock()
	t.Cleanup(func() {
		sess.sftpMu.Lock()
		sess.sftp, sess.sftpSess = nil, nil
		sess.sftpMu.Unlock()
	})

	deadline := time.Now().Add(10 * time.Second)
	raw := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- sess.transfer(func(c *sftp.Client) error {
			err := PullWithOptions(c, fifo, dst, TransferOptions{})
			raw <- err
			return err
		})
	}()
	waitTransferWedged(t, sess, dst, deadline)

	// The flag goes up after the request is on the wire, and it is raised here
	// rather than through Terminate on purpose: Terminate also records that it
	// caught a transfer, and this case exists to show the connection-lost structure
	// carries the mapping when that record is absent.
	sess.terminated.Store(true)
	sess.sftpMu.Lock()
	caught := sess.terminateCaughtTransfer.Load()
	sess.sftpMu.Unlock()
	if caught {
		t.Fatalf("the in-flight record is set, so this case no longer isolates the structural signal")
	}

	sess.sftpMu.Lock()
	subsystem := sess.sftpSess
	sess.sftpMu.Unlock()
	if subsystem == nil {
		t.Fatalf("the session holds no subsystem session to close")
	}
	if err := subsystem.Close(); err != nil {
		t.Fatalf("close the subsystem session: %v", err)
	}

	var own error
	select {
	case own = <-raw:
	case <-time.After(time.Until(deadline)):
		t.Fatalf("closing the subsystem did not fail the in-flight request")
	}
	var err error
	select {
	case err = <-done:
	case <-time.After(time.Until(deadline)):
		t.Fatalf("transfer did not return after its subsystem died")
	}

	if !isTeardownWreckage(own) {
		t.Fatalf("the in-flight failure did not surface as a teardown shape this case pins: %T %v", own, own)
	}
	if transferOwnFailure(own) {
		t.Fatalf("the teardown failure is classified as the request's own, so this case no longer pins the class signal: %v", own)
	}
	if transferTeardownDebris(own) {
		// The broadcast shape, which is what this case exists for: the structure
		// alone has to carry the mapping, with the record provably clear.
		if !errors.Is(err, ErrTerminated) {
			t.Fatalf("in-flight request torn down with the flag up and no in-flight record = %v, want ErrTerminated (raw %v)", err, own)
		}
	} else {
		// The write landed after the channel was gone, so there is no structure for
		// the mapping to go on and no record either - the case then documents the
		// residual instead, and says so rather than passing quietly. The structural
		// signal this case names is pinned without timing by
		// TestTerminationClassificationOfTeardownShapes.
		if errors.Is(err, ErrTerminated) {
			t.Fatalf("an unclassifiable send failure with no in-flight record was mapped to the termination, which is the guessing this mapping forbids: %v (raw %v)", err, own)
		}
		if !errors.Is(err, own) {
			t.Fatalf("the send-phase failure was replaced instead of reported: got %v, want %v", err, own)
		}
		t.Logf("teardown surfaced as the send-phase shape; the class signal is covered by the classification case")
	}
}

// TestTerminationClassificationOfTeardownShapes pins the three classifier decisions
// that the timing-shaped cases cannot pin on their own, without any scheduling in
// the way. Each value is the exact shape the library or transfer.go produces:
// connectionLostError's double wrap (module conn.go:218-223), (*conn).sendPacket's
// failed write (packet.go:350-351), a msg.Agent* wrapper around a normalised answer
// (client.go normaliseError turns FxPermissionDenied into fs.ErrPermission and
// transfer.go's untagged remote sites wrap it), and ownVerdict's marker.
//
// It exists because parts of the mapping had no red-able injection at all: a bare
// io.EOF must sit in neither class, and the four sentinel fallback. Excluding it
// from the teardown class is what stops an ordinary end of file (the subsystem
// re-open on a dead transport reports one) from being swallowed as wreckage - a
// torn channel is carried instead by the connection-lost structure or by the
// in-flight record, as the t.Logf below says about the record. The two io.EOF
// assertions below are what keep end of file out of both classes: the check on
// transferTeardownDebris(io.EOF) goes red when io.EOF is added to that class, the
// check on transferOwnFailure(io.EOF) goes red when io.EOF is added to that
// function's four-sentinel fallback. Those are the two widening directions a later
// "fix" could take. Dropping that fallback itself is pinned further down, by the
// normalised peer answer.
func TestTerminationClassificationOfTeardownShapes(t *testing.T) {
	broadcast := fmt.Errorf("%w: %w", sftp.ErrSSHFxConnectionLost, io.EOF)
	if !transferTeardownDebris(broadcast) {
		t.Fatalf("the value the library broadcasts for a lost channel is not the teardown class: %v", broadcast)
	}
	if transferOwnFailure(broadcast) {
		t.Fatalf("teardown wreckage is classified as the request's own verdict: %v", broadcast)
	}

	if transferTeardownDebris(io.EOF) {
		t.Fatalf("a bare io.EOF became the teardown class, which the comment on transferTeardownDebris rules out on purpose: %v", io.EOF)
	}
	// io.EOF is not one of the four sentinels and is not a verdict: this is the
	// shape the historic red arrived in when the read hit end of file, so the
	// exclusion above is what keeps it out of the teardown class. Asserted, not
	// logged: classifying it as the request's own verdict would make a torn
	// channel look like an operator error and print a failure line on SIGTERM.
	if transferOwnFailure(io.EOF) {
		t.Fatalf("a bare io.EOF was classified as the request's own verdict, so the mapping would report an end-of-file read instead of the termination: %v", io.EOF)
	}
	t.Logf("io.EOF is neither class, which is why the mapping needs the in-flight record for it")

	sendFailure := sendPacketFailureShape()
	if transferTeardownDebris(sendFailure) {
		t.Fatalf("the send-phase failure was classified as the teardown class, so CHANGELOG.md's residual no longer describes the code: %v", sendFailure)
	}
	if transferOwnFailure(sendFailure) {
		t.Fatalf("the send-phase failure was classified as the request's own verdict: %v", sendFailure)
	}

	normalised := msg.AgentOpenRemote("down.bin", fs.ErrPermission)
	if !transferOwnFailure(normalised) {
		t.Fatalf("a normalised peer answer is not recognised as the request's own, so the sentinel fallback has been dropped: %v", normalised)
	}
	if transferTeardownDebris(normalised) {
		t.Fatalf("a peer's permission answer carries the teardown class: %v", normalised)
	}
	exists := msg.AgentStatFailed("up.bin", fs.ErrExist)
	if !transferOwnFailure(exists) {
		t.Fatalf("a local condition that matches fs.ErrExist is not recognised: %v", exists)
	}
	if !transferOwnFailure(ownVerdict(errors.New("an unlisted errno"))) {
		t.Fatalf("the production-side marker is not honoured, so tagging buys nothing: %v", errors.New("x"))
	}
	if transferOwnFailure(errors.New("nothing about this error identifies it")) {
		t.Fatalf("the classifier now accepts any error as a verdict, which would stop the teardown from ever mapping")
	}
}

// TestTerminateWithoutInFlightTransferLeavesOwnFailure pins the narrowing inside
// Terminate: the in-flight record is only raised when a transfer was actually
// running when the signal started. Drop that condition and the record becomes a
// copy of the termination flag, so every later failure of the session would be
// swallowed - and the first assertion below goes red. Together with
// TestStaleCaughtTransferRecordSwallowsLateCachedTransfer, which shows what a
// raised record does, this is the whole story of the record: set only for the
// transfer the signal caught.
func TestTerminateWithoutInFlightTransferLeavesOwnFailure(t *testing.T) {
	live := connectChain(t, startChain(t))

	// A session with no subsystem installed and nothing in flight.
	sess := &Session{client: live.client, ended: make(chan struct{})}

	// Nothing is in flight when the signal lands.
	sess.Terminate()

	sess.sftpMu.Lock()
	caught := sess.terminateCaughtTransfer.Load()
	sess.sftpMu.Unlock()
	if caught {
		t.Fatalf("Terminate recorded an in-flight transfer although none was running, so the record no longer says what its name says")
	}
	if !sess.terminated.Load() {
		t.Fatalf("Terminate did not raise the termination flag, so the case tested nothing")
	}

	// The other two inputs a rewrite would need are also absent for a failure of
	// the operator's own: it carries no teardown structure and no verdict marker,
	// which is what makes the record above the only thing that could swallow it.
	own := msg.AgentMkdirRemote("sub", errors.New("mkdir failed on the peer"))
	if transferTeardownDebris(own) || transferOwnFailure(own) {
		t.Fatalf("the fixture error is not the unclassified shape this case needs: %v", own)
	}
}

// TestStaleCaughtTransferRecordSwallowsLateCachedTransfer pins the residual the
// in-flight record leaves open, as it actually behaves rather than as it should.
//
// A record set by a signal that caught one transfer is never cleared, and
// beginTransfer hands back a cached subsystem before it reads terminated (its
// refusal sits after that return), so a second transfer started after the signal
// can have its own, untagged failure rewritten as the termination. This slice does
// not close that window and does not claim it is closed: the gate belongs to #57,
// which moved the terminated || closing check ahead of the cached return in
// fe0beed4039c7403b71ce0f9258efae021e40239. The case therefore asks beginTransfer
// which of the two states it is in and asserts the consequence of that state -
// swallowed by the stale record while the window is open, refused outright once the
// gate is in front of the cached return - and fails on any third combination. The
// record is only ever meant to describe the transfer that was in flight when the
// signal started; scoping it to that transfer (clearing it once the transfer ends)
// is what turns the first branch red.
func TestStaleCaughtTransferRecordSwallowsLateCachedTransfer(t *testing.T) {
	live := connectChain(t, startChain(t))

	sess := &Session{ended: make(chan struct{})}
	sess.sftpMu.Lock()
	sess.sftp = live.sftp
	sess.sftpMu.Unlock()
	t.Cleanup(func() {
		sess.sftpMu.Lock()
		sess.sftp = nil
		sess.sftpMu.Unlock()
	})

	// First transfer: caught by the signal, which is what raises the record.
	if _, _, caught := underParkedTerminate(t, sess, func(*sftp.Client) error {
		return errors.New("first transfer torn down by the signal")
	}); !caught {
		t.Fatalf("the first transfer left no in-flight record, so the case cannot reach the stale window")
	}

	// A second transfer, started after the signal. beginTransfer decides which of
	// the two shapes this session is in; the probe is that call itself.
	cl, beginErr := sess.beginTransfer()
	if beginErr == nil && cl != nil {
		if sess.endTransfer() {
			t.Fatalf("the probe transfer was reported as interrupted, which is not the shape this case documents")
		}
		own := msg.AgentMkdirRemote("late", errors.New("mkdir failed on the peer"))
		got := sess.transfer(func(*sftp.Client) error { return own })
		if !errors.Is(got, ErrTerminated) {
			t.Fatalf("the stale record no longer swallows a late cached transfer (got %v, own %v): the record is scoped now - move this case and the residual in CHANGELOG.md together", got, own)
		}
		if errors.Is(got, own) {
			t.Fatalf("the late transfer reported its own failure, which contradicts the residual this case pins: %v", got)
		}
		t.Logf("residual live: a late cached transfer was rewritten by the stale in-flight record (own %v)", own)
		return
	}
	if errors.Is(beginErr, ErrTerminated) && cl == nil {
		if sess.endTransfer() {
			t.Fatalf("the refused probe was reported as interrupted: %v", beginErr)
		}
		t.Logf("residual closed at the source: beginTransfer refuses the late transfer before the cached return (%v)", beginErr)
		return
	}
	_ = sess.endTransfer()
	t.Fatalf("beginTransfer gave neither shape for a late transfer (client %v, err %v): the union this case describes changed", cl != nil, beginErr)
}

// TestCaughtTerminateRewritesCopyStageLocalFailure pins the boundary this slice
// drew instead of crossing it: PushWithOptions and PullWithOptions leave their
// io.Copy failures untagged, because the same call can fail on either half and no
// structure says which. Here the local half fails - reading a directory as if it
// were a file gives EISDIR before a single byte reaches the peer - and because the
// signal caught the transfer, the operator gets "已终止" instead of the reason.
//
// That is a residual, written up in CHANGELOG.md and in transferOwnFailure's
// comment, not a covered case. Tagging the two copy sites is the alternative that
// was rejected: it would need the copy split in two, and the split loses the
// library's own ReadFrom/WriteTo path. If a later change tags those sites, the
// `transferOwnFailure(raw)` assertion below goes red and both this comment and
// CHANGELOG.md have to move with it.
func TestCaughtTerminateRewritesCopyStageLocalFailure(t *testing.T) {
	live := connectChain(t, startChain(t))
	srcDir := t.TempDir()
	remote := filepath.Join(t.TempDir(), "sink.bin")

	sess := &Session{ended: make(chan struct{})}
	sess.sftpMu.Lock()
	sess.sftp = live.sftp
	sess.sftpMu.Unlock()
	t.Cleanup(func() {
		sess.sftpMu.Lock()
		sess.sftp = nil
		sess.sftpMu.Unlock()
	})

	raw, got, _ := underParkedTerminate(t, sess, func(c *sftp.Client) error {
		return PushWithOptions(c, srcDir, remote, TransferOptions{})
	})
	if raw == nil {
		t.Fatalf("pushing a directory as the source did not fail at the copy stage")
	}
	if !errors.Is(raw, syscall.EISDIR) {
		t.Fatalf("fixture produced %T %v, want the local read of a directory (EISDIR)", raw, raw)
	}
	if transferOwnFailure(raw) {
		t.Fatalf("the copy-stage local failure is now tagged as a verdict: the boundary in transfer.go's comment and CHANGELOG.md no longer matches the code (raw %v)", raw)
	}
	if !errors.Is(got, ErrTerminated) {
		t.Fatalf("the copy-stage local failure was reported instead of rewritten, so the residual this case fences has closed: got %v, want ErrTerminated (raw %v)", got, raw)
	}
}

// underParkedTerminate runs op as a real transfer on sess while holding
// Terminate parked between raising the flag and reaching interruptTransfer, so
// the session carries an in-flight record for this transfer and nothing else.
// It returns what the operation returned and what transfer() handed back, plus
// the in-flight record read back under the lock.
func underParkedTerminate(t *testing.T, sess *Session, op func(*sftp.Client) error) (raw error, got error, caught bool) {
	t.Helper()

	fc := &parkedControlConn{entered: make(chan struct{}), release: make(chan struct{})}
	sess.streams = proto.NewDispatch(fc)
	entered := make(chan struct{})
	proceed := make(chan struct{})
	t.Cleanup(func() {
		fc.letByeFinish()
		closeSafe(proceed)
	})

	done := make(chan error, 1)
	go func() {
		done <- sess.transfer(func(c *sftp.Client) error {
			close(entered)
			<-proceed
			raw = op(c)
			return raw
		})
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("the transfer never entered its operation")
	}

	terminated := make(chan struct{})
	go func() {
		sess.Terminate()
		close(terminated)
	}()
	select {
	case <-fc.entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("Terminate never reached its bye write")
	}
	sess.sftpMu.Lock()
	caught = sess.terminateCaughtTransfer.Load()
	sess.sftpMu.Unlock()
	if !caught {
		t.Fatalf("Terminate did not record the in-flight transfer, so the case cannot pin the latch window")
	}

	close(proceed)
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the transfer did not finish after it was released")
	}
	fc.letByeFinish()
	select {
	case <-terminated:
	case <-time.After(5 * time.Second):
		t.Fatalf("Terminate never finished")
	}
	return raw, got, caught
}

// TestVerdictPushToRemoteDirectorySurvivesCaughtTerminate pins the class the
// latch must never rewrite: msg.AgentRemotePathIsDir is the agent's own refusal
// and carries no wrapped cause at all, so no sentinel test can ever recognise it.
// It failed under the mapping that only asked whether a termination was in
// progress, which is why the marker - not a longer whitelist - is what keeps it.
func TestVerdictPushToRemoteDirectorySurvivesCaughtTerminate(t *testing.T) {
	live := connectChain(t, startChain(t))
	src, _ := bigLocalFile(t)

	sess := &Session{ended: make(chan struct{})}
	sess.sftpMu.Lock()
	sess.sftp = live.sftp
	sess.sftpMu.Unlock()
	t.Cleanup(func() {
		sess.sftpMu.Lock()
		sess.sftp = nil
		sess.sftpMu.Unlock()
	})

	raw, got, _ := underParkedTerminate(t, sess, func(c *sftp.Client) error {
		return PushWithOptions(c, src, "/tmp/somedir/", TransferOptions{})
	})
	if !strings.Contains(raw.Error(), "是目录") {
		t.Fatalf("fixture did not produce the directory refusal this case pins: %v", raw)
	}
	if errors.Is(got, ErrTerminated) {
		t.Fatalf("the latch rewrote the agent's own directory refusal into a termination: got %v, want %v", got, raw)
	}
	if !errors.Is(got, raw) {
		t.Fatalf("the directory refusal was replaced, not preserved: got %v, want %v", got, raw)
	}
}

// TestVerdictLocalMkdirNonWhitelistedErrnoSurvivesCaughtTerminate pins the wider
// class: a wrapper that does carry a cause with %w, whose inner errno is not one
// of the filesystem sentinels the older mapping knew. os.MkdirAll under a path
// whose parent is a regular file reports ENOTDIR, which is neither
// ErrNotExist/ErrExist/ErrPermission nor teardown debris - under a whitelist
// scheme this is exactly the shape that keeps falling through as new errnos show
// up (ENOSPC, EROFS, short writes and the rest).
func TestVerdictLocalMkdirNonWhitelistedErrnoSurvivesCaughtTerminate(t *testing.T) {
	live := connectChain(t, startChain(t))
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x\n"), 0o600); err != nil {
		t.Fatalf("write blocking regular file: %v", err)
	}
	remote := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(remote, []byte("payload\n"), 0o600); err != nil {
		t.Fatalf("write remote fixture: %v", err)
	}
	dst := filepath.Join(blocker, "sub", "out.bin")

	sess := &Session{ended: make(chan struct{})}
	sess.sftpMu.Lock()
	sess.sftp = live.sftp
	sess.sftpMu.Unlock()
	t.Cleanup(func() {
		sess.sftpMu.Lock()
		sess.sftp = nil
		sess.sftpMu.Unlock()
	})

	raw, got, _ := underParkedTerminate(t, sess, func(c *sftp.Client) error {
		return PullWithOptions(c, remote, dst, TransferOptions{Force: true})
	})
	if errors.Is(raw, fs.ErrNotExist) || errors.Is(raw, fs.ErrExist) || errors.Is(raw, fs.ErrPermission) {
		t.Fatalf("fixture produced a whitelisted errno, so it no longer pins the non-whitelisted class: %v", raw)
	}
	if !strings.Contains(raw.Error(), "创建本地目录") {
		t.Fatalf("fixture did not reach the local mkdir wrapper: %v", raw)
	}
	if errors.Is(got, ErrTerminated) {
		t.Fatalf("the latch rewrote a non-whitelisted local errno into a termination: got %v, want %v", got, raw)
	}
	if !errors.Is(got, raw) {
		t.Fatalf("the local failure was replaced, not preserved: got %v, want %v", got, raw)
	}
}

// TestVerdictRemoteStatusCodeSurvivesCaughtTerminate pins the middle test of the
// classifier on a site this slice does not tag. PushWithOptions reaches the peer for
// MkdirAll, so its wrapper can carry either teardown debris or an answer from the
// host - tagging it as a verdict would be wrong, and a sentinel list would have to
// name every code. The structural fact that settles it is the status packet
// itself: on this path *sftp.StatusError only arrives from a host reply, which
// means the channel was up, so the failure is the peer's verdict. That is a claim
// about this path, not about the type: the library also synthesises the value
// locally in two places this path cannot reach (see transferOwnFailure's comment
// in session.go). Here the remote parent is a regular file, which the host
// reports as a generic failure code.
func TestVerdictRemoteStatusCodeSurvivesCaughtTerminate(t *testing.T) {
	live := connectChain(t, startChain(t))
	src, _ := bigLocalFile(t)
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x\n"), 0o600); err != nil {
		t.Fatalf("write blocking regular file: %v", err)
	}

	sess := &Session{ended: make(chan struct{})}
	sess.sftpMu.Lock()
	sess.sftp = live.sftp
	sess.sftpMu.Unlock()
	t.Cleanup(func() {
		sess.sftpMu.Lock()
		sess.sftp = nil
		sess.sftpMu.Unlock()
	})

	raw, got, _ := underParkedTerminate(t, sess, func(c *sftp.Client) error {
		return PushWithOptions(c, src, filepath.Join(blocker, "sub", "up.bin"), TransferOptions{})
	})
	var status *sftp.StatusError
	if !errors.As(raw, &status) {
		t.Fatalf("the host answer did not surface as a status error, so this case no longer pins that class: %T %v", raw, raw)
	}
	if errors.Is(raw, sftp.ErrSSHFxConnectionLost) {
		t.Fatalf("the answer carries the teardown class instead of a peer verdict: %v", raw)
	}
	if errors.Is(got, ErrTerminated) {
		t.Fatalf("the latch rewrote the host's status answer into a termination: got %v, want %v", got, raw)
	}
	if !errors.Is(got, raw) {
		t.Fatalf("the host's status answer was replaced, not preserved: got %v, want %v", got, raw)
	}
}

// TestTerminationSilenceCoversDebrisNotVerdict asserts the two SIGTERM properties
// together, in one test: the round the teardown kills stays off the terminal, and
// a round that failed on what the agent itself decided keeps its reason instead of
// being recast as the termination.
//
// Half one goes through dispatch, because that is where the silence contract lives
// (it returns without writing when the transfer reports ErrTerminated): a wedged
// pull whose subsystem dies under a parked Terminate must leave an empty terminal,
// with no termination text either.
//
// Half two asserts the verdict half at the Pull/Push boundary rather than through
// dispatch. The reason is that a verdict round under a caught latch is the one
// shape where the two clauses cannot both be satisfied at the terminal without
// deciding what Run reports after SIGTERM, and that sequencing belongs to the
// sibling pieces, not here: this slice's job is that transfer() stops rewriting the
// verdict, and that is what the assertion pins.
func TestTerminationSilenceCoversDebrisNotVerdict(t *testing.T) {
	t.Run("teardown round stays silent on the terminal", func(t *testing.T) {
		live := connectChain(t, startChain(t))
		fifo := sinkFIFO(t)
		releaseFIFO(t, fifo)

		fc := &parkedControlConn{entered: make(chan struct{}), release: make(chan struct{})}
		sess := &Session{client: live.client, streams: proto.NewDispatch(fc), ended: make(chan struct{})}
		sess.sftpMu.Lock()
		sess.sftp, sess.sftpSess = live.sftp, live.sftpSess
		sess.sftpMu.Unlock()
		t.Cleanup(func() {
			fc.letByeFinish()
			sess.sftpMu.Lock()
			sess.sftp, sess.sftpSess = nil, nil
			sess.sftpMu.Unlock()
		})

		out := &syncBuffer{}
		deadline := time.Now().Add(15 * time.Second)
		wedged := filepath.Join(t.TempDir(), "pulled.bin")
		returned := make(chan struct{})
		go func() {
			sess.dispatch(Request{ID: 11, Op: "pull", Remote: fifo, Local: wedged}, out)
			close(returned)
		}()
		waitTransferWedged(t, sess, wedged, deadline)
		go sess.Terminate()
		select {
		case <-fc.entered:
		case <-time.After(time.Until(deadline)):
			t.Fatalf("Terminate never reached its bye write")
		}
		sess.sftpMu.Lock()
		subsystem := sess.sftpSess
		sess.sftpMu.Unlock()
		if subsystem == nil {
			t.Fatalf("the wedged transfer lost its subsystem session before the test could close it")
		}
		if err := subsystem.Close(); err != nil {
			t.Fatalf("close the subsystem session: %v", err)
		}
		select {
		case <-returned:
		case <-time.After(time.Until(deadline)):
			t.Fatalf("dispatch did not return after the subsystem died:\n%s", out.String())
		}
		fc.letByeFinish()
		body := out.String()
		if got := strings.Count(body, "\"op\":\"pull\""); got != 0 {
			t.Fatalf("SIGTERM teardown wrote %d transfer response lines, want none:\n%s", got, body)
		}
		if got := strings.Count(body, ErrTerminated.Error()); got != 0 {
			t.Fatalf("the silent end leaked the termination text %d times:\n%s", got, body)
		}
	})

	t.Run("verdict round keeps its own reason", func(t *testing.T) {
		live := connectChain(t, startChain(t))
		src, _ := bigLocalFile(t)
		sess := &Session{ended: make(chan struct{})}
		sess.sftpMu.Lock()
		sess.sftp = live.sftp
		sess.sftpMu.Unlock()
		t.Cleanup(func() {
			sess.sftpMu.Lock()
			sess.sftp = nil
			sess.sftpMu.Unlock()
		})

		raw, got, _ := underParkedTerminate(t, sess, func(c *sftp.Client) error {
			return PushWithOptions(c, src, "/tmp/somedir/", TransferOptions{})
		})
		if !strings.Contains(raw.Error(), "是目录") {
			t.Fatalf("fixture did not produce the directory refusal: %v", raw)
		}
		if errors.Is(got, ErrTerminated) {
			t.Fatalf("verdict under a caught termination was recast as the end of the session: got %v, want %v", got, raw)
		}
		if !errors.Is(got, raw) {
			t.Fatalf("verdict was replaced rather than preserved: got %v, want %v", got, raw)
		}
	})
}

// closeSafe closes a channel that a cleanup may reach before its owner did.
func closeSafe(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

// waitTransferWedged blocks until the session observably sits inside a
// transfer that only this test's next move can end, so a termination
// afterwards lands on a wedged transfer instead of racing the REPL's read of
// the input line.
//
// The observation is three checks plus one inference drawn from the code, and the
// claim stops there: the transfer is in flight (`Session.transferring`), the
// subsystem client is installed (`Session.sftp` is non-nil), and no local artifact
// exists yet. That the pull line was already dispatched is not measured here - it
// follows from `Session.transferring` being set only by beginTransfer, which the
// pull reaches after Run takes the line. Two session fields are read under one
// sftpMu section; the artifact check runs after the unlock. Nothing here identifies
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
