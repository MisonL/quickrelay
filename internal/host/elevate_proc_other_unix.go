//go:build !windows && !linux

package host

import "syscall"

// elevateProcAttr returns no parent-death attribute: macOS has no
// PR_SET_PDEATHSIG equivalent, so the sudo relaunch cannot be tied to the outer
// host by the kernel there. LauncherGuard's poll is the only mechanism on that
// platform, which is why the elevated host watches the launcher pid rather than
// trusting a signal.
func elevateProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}
