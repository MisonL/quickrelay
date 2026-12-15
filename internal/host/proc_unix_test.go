//go:build !windows

package host

import "syscall"

// processGone reports whether the probe process no longer exists.
func processGone(pid int) bool {
	return syscall.Kill(pid, 0) == syscall.ESRCH
}
