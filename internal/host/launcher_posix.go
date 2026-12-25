//go:build !windows

package host

import (
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

// LauncherGuard watches the process that started this elevated host and calls
// onGone once when that launcher is gone. It is armed only for the process sudo
// relaunched (cmd/host passes the pid through --launcher-pid, see
// ElevationArgs); an ordinary run has nothing to watch.
//
// The shape that needs it is
//
//	outer host -> sudo -> sudo's monitor -> elevated host
//
// and no single kernel mechanism covers it. What each arm is responsible for, so
// this is not read as stronger than it is:
//
//   - Pdeathsig on the sudo child (elevate_proc_linux.go) ends the sudo process
//     itself when the outer host dies. It names that one process and no more: sudo's
//     monitor is a child of sudo rather than of the outer host, so the elevated host
//     is neither signalled by this arm nor reparented by it, and whether the monitor
//     cleans up after sudo is sudo's behaviour rather than anything this repo
//     verifies.
//   - the parent check below ends this process when its own parent dies, which
//     covers a relaunch without an intermediate and a sudo that tears its monitor
//     down on the way out. Being reparented while the launcher still lives would
//     end the host early, but that state means the supervisor above this process is
//     already gone; the poll alone would miss it.
//   - the launcher pid poll is the only arm that reaches the shape above with the
//     monitor still alive, so it is the mechanism, not a belt. Its residue bound
//     is one interval (cmd/host uses one second). It can only under-react, never
//     false-fire: a pid reads alive whether it names the launcher, a zombie the
//     launcher has not been reaped into yet, or a recycled unrelated process.
//
// Residual risk of the poll, written up in docs/known-limitations.md rather than
// claimed away: it asks "does this pid still name a process", not "is it still the
// same process", so a launcher whose pid was recycled or not yet reaped keeps the
// elevated host running. On Linux that window is long, since pids wrap only after
// reaching /proc/sys/kernel/pid_max.
func LauncherGuard(launcherPID int, interval time.Duration, onGone func()) (stop func()) {
	if launcherPID <= 1 || launcherPID == os.Getpid() || onGone == nil {
		// No usable value (an ordinary run, or a nonsensical one that would make
		// the elevated host kill itself at once): arm nothing.
		return func() {}
	}
	if interval <= 0 {
		interval = time.Second
	}
	initialPPID := os.Getppid()
	stopCh := make(chan struct{})
	var fire sync.Once
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if launcherGone(launcherPID, initialPPID) {
					fire.Do(onGone)
					return
				}
			}
		}
	}()
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() { close(stopCh) })
	}
}

// launcherGone reports whether the launcher is no longer there, either because
// this process was reparented (its own parent died) or because the recorded
// launcher pid stopped naming a process.
func launcherGone(launcherPID, initialPPID int) bool {
	if os.Getppid() != initialPPID {
		return true
	}
	err := syscall.Kill(launcherPID, 0)
	if err == nil {
		return false
	}
	// EPERM means the process exists but belongs to somebody else: still alive.
	// Anything else (ESRCH in particular) is taken as gone.
	return !errors.Is(err, syscall.EPERM)
}
