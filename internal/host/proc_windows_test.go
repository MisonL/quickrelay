//go:build windows

package host

// processGone is only used by POSIX process-group tests, which skip on
// Windows; the host package's Windows shell is covered on a real machine.
func processGone(pid int) bool { return true }
