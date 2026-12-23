//go:build !windows

package testproc

import "syscall"

// killProcessGroup sends SIGKILL to the process group the pid leads: children
// started with Setpgid are their own group leaders, so this reaches
// grandchildren holding stdout/stderr. A direct syscall rather than an
// external pkill (the #45 fix in internal/host/proc_unix_test.go) so the group
// kill cannot miss its deadline under extreme load and leave a grandchild
// alive. Only a pid that is its own group leader is killed; if Setpgid could
// not be set the pid shares the test's group and Getpgid returns the test's
// own pgid, which must not be signalled - that case returns errNoOwnGroup so
// killTree reports treeKilled=false (no tree kill happened).
func killProcessGroup(pid int) error {
	pgid, err := syscall.Getpgid(pid)
	if err != nil || pgid != pid {
		return errNoOwnGroup
	}
	return syscall.Kill(-pgid, syscall.SIGKILL)
}
