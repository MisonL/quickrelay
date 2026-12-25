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
//   - the launcher pid poll is the mechanism, not a belt: it is the only arm that
//     reaches the shape above with the monitor still alive. Its residue bound is one
//     interval (cmd/host uses one second), and it can only under-react, never
//     false-fire: a pid reads alive whether it names the launcher, a zombie the
//     launcher has not been reaped into yet, or a recycled unrelated process.
//
// A change of *parent* is deliberately not a trigger. This process's parent is
// sudo's monitor rather than the launcher, so the monitor going away - on its own,
// or by way of a subreaper adopting this process - re-parents the elevated host
// while the launcher is still sitting there. Ending the host on that evidence would
// kill a working host, and it buys nothing: the launcher's disappearance is watched
// directly. The parent is not consulted at all, and
// TestElevatedHostSurvivesReparenting pins both halves: a re-parenting with the
// launcher alive leaves the elevated host running, and killing the launcher still
// ends it.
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
				if launcherGone(launcherPID) {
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

// launcherGone reports whether the recorded launcher pid stopped naming a process.
// It is the guard's only condition, on purpose: what a parent change could have told
// us is either that same fact or no evidence about the launcher at all.
func launcherGone(launcherPID int) bool {
	// EPERM means the process exists but belongs to somebody else: still alive.
	// Anything else (ESRCH in particular) is taken as gone.
	err := syscall.Kill(launcherPID, 0)
	return err != nil && !errors.Is(err, syscall.EPERM)
}
