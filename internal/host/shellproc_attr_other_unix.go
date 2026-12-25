//go:build !windows && !linux

package host

import "syscall"

// shellProcAttr puts a command in its own process group. There is no
// parent-death signal to add: macOS has no PR_SET_PDEATHSIG equivalent and no
// job object, so a host that is killed there still leaves its shells running.
// That gap stays open on purpose and is written up per platform in
// docs/known-limitations.md (item 225 entry 3).
func shellProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
