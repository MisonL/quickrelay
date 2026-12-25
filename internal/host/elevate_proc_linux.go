//go:build linux

package host

import "syscall"

// elevateProcAttr ties the sudo process itself to this one: when the outer host
// dies, the kernel signals SIGKILL to its direct child, which is sudo. It is the
// parent-death arm the platform offers, set without Setpgid on purpose - the
// password prompt has to stay in the terminal's foreground process group.
//
// It stops at that one process: PR_SET_PDEATHSIG names the direct child only, and
// the elevated host sits below sudo's monitor, which is sudo's child rather than
// this one's. Whether that monitor tears the command down when sudo is killed
// depends on sudo's own teardown and is not something this repo verifies (no real
// sudo on a runner), so the deterministic arm for the elevated host is
// LauncherGuard - and on macOS, where there is no PR_SET_PDEATHSIG at all, it is
// the only arm.
func elevateProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
