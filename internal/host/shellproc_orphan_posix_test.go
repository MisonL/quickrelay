//go:build !windows

package host

import (
	"strconv"
	"syscall"
)

// probeFreshShape is the POSIX one-shot shape: a single process that ignores
// stdin and stdout, so the only thing that can end it is the parent-death
// signal under test. `exec` replaces the shell with the sleep, which keeps the
// command at one process and one pid - a POSIX grandchild is out of scope here
// because PR_SET_PDEATHSIG is not inherited by descendants (the residual gap
// docs/known-limitations.md records).
func probeFreshShape() probeShape {
	marker := probeMarkerPath("fresh.ready")
	return probeShape{
		command: "echo $$ > " + shellSingleQuote(marker) +
			"; exec sleep " + strconv.Itoa(probeLifetimeSeconds),
		markerFile: marker,
		// The marker carries the command's own pid, not a descendant's.
		markerIsDescendantPID: false,
	}
}

// probePersistentShape is the POSIX persistent-shell shape: the command runs
// inside the session shell and execs into a sleep, so the shell process itself
// is the process that has to die with the host.
func probePersistentShape() probeShape {
	marker := probeMarkerPath("persistent.ready")
	return probeShape{
		command: "echo $$ > " + shellSingleQuote(marker) +
			"; exec sleep " + strconv.Itoa(probeLifetimeSeconds),
		markerFile: marker,
		// The marker carries the command's own pid, not a descendant's.
		markerIsDescendantPID: false,
	}
}

// probeExpectedPIDs is one: the session shell (or the one-shot shell) and
// nothing below it.
func probeExpectedPIDs() int { return 1 }

// terminateStrayProcess ends a probe process the parent could not otherwise
// reclaim, so a failing run does not leave a 60-second sleep behind in the
// runner's process table. Guarded by processGone: the pid is one this test
// created, and killing a recycled pid would hit an unrelated process.
func terminateStrayProcess(pid int) {
	if processGone(pid) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}
