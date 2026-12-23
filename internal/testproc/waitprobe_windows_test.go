//go:build windows

package testproc

import (
	"errors"
	"time"
)

// childStillRunning is the Windows compilation stub for the POSIX probe in
// waitprobe_unix_test.go. syscall.Wait4 and syscall.WNOHANG do not exist on
// Windows, and the only caller (TestKillProcessGroupSkipsNonLeaderPid) skips
// under posixOnly, so this build only needs the symbol to exist.
func childStillRunning(pid int, grace time.Duration) (running bool, status string, err error) {
	return false, "", errors.New("childStillRunning is POSIX-only")
}
