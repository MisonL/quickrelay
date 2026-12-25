//go:build linux

package host

import "syscall"

// shellProcAttr puts a command in its own process group, so the kill paths can
// take the whole tree with one group signal and the group is never the host's,
// and arms PR_SET_PDEATHSIG so the kernel ends the command when the host is
// killed or crashes instead of orphaning it (item 225 entry 3).
//
// Two boundaries come with the mechanism and are recorded in
// docs/known-limitations.md rather than papered over:
//
//   - Pdeathsig is tied to the thread that created the process, not to the
//     process (syscall/exec_linux.go, go.dev/issue/27505). It would fire early
//     if that thread exited while the host lived on; Go retires a thread only
//     when a goroutine that called runtime.LockOSThread ends without unlocking,
//     and nothing on this start path locks one, so the signal arrives at host
//     exit as intended.
//   - the signal reaches the direct child only, because the setting is not
//     inherited by descendants. A grandchild the command started survives the
//     shell and is not covered by the session TTL either.
func shellProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
