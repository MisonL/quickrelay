//go:build !windows

package testproc

import (
	"errors"
	"fmt"
	"syscall"
	"time"
)

// childStillRunning polls pid with Wait4 + WNOHANG for at most grace and
// reports whether the process is still running. wpid == 0 means "nothing to
// report yet" (still running); wpid == pid means it exited, with status
// describing how it died - that call also reaps the child, so the caller's
// cleanup has nothing left to wait for.
//
// Wait4 rather than Signal(syscall.Signal(0)): a SIGKILLed child nobody has
// reaped yet is a zombie, and on both Linux and macOS a zombie still answers
// kill(pid, 0) successfully, so a signal-0 probe would also pass for an
// implementation that killed only the direct child. SIGKILL delivery is
// asynchronous (the child dies when next scheduled), so one immediate WNOHANG
// poll could miss a child that was just signalled; only grace worth of zero
// results counts as still running.
func childStillRunning(pid int, grace time.Duration) (running bool, status string, err error) {
	deadline := time.Now().Add(grace)
	for {
		var ws syscall.WaitStatus
		wpid, waitErr := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if waitErr != nil {
			if errors.Is(waitErr, syscall.EINTR) {
				continue
			}
			return false, "", fmt.Errorf("wait4(%d): %w", pid, waitErr)
		}
		if wpid != 0 {
			return false, fmt.Sprintf("wait status %#x (exited=%v exitcode=%d signaled=%v signal=%d)",
				uint32(ws), ws.Exited(), ws.ExitStatus(), ws.Signaled(), int(ws.Signal())), nil
		}
		if time.Now().After(deadline) {
			return true, "", nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}
