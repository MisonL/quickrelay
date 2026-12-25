//go:build linux

package host

import "syscall"

// elevateProcAttr is a placeholder for the sudo child's process attributes; the
// next commit arms it. See elevate_proc_other_unix.go for the platform boundary.
func elevateProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}
