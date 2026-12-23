//go:build !windows

package host

import "syscall"

// processGone reports whether the probe process no longer exists.
func processGone(pid int) bool {
	return syscall.Kill(pid, 0) == syscall.ESRCH
}

// killTestProcessGroup sends SIGKILL to the process group the pid leads:
// children started with Setpgid are their own group leaders, so this reaches
// grandchildren holding stdout/stderr. Only a pid that is its own group leader
// is killed; if Setpgid could not be set the pid shares the test's group and
// Getpgid returns the test's own pgid, which must not be signalled. A direct
// syscall rather than an external pkill so the kill cannot miss its deadline
// under load and leave the grandchild alive.
func killTestProcessGroup(pid int) error {
	pgid, err := syscall.Getpgid(pid)
	if err != nil || pgid != pid {
		return nil
	}
	return syscall.Kill(-pgid, syscall.SIGKILL)
}
