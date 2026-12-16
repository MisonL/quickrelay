//go:build !windows

package host

import (
	"errors"
	"syscall"
)

// isConnRefused reports whether err wraps the platform's "connection refused"
// error. On POSIX that is ECONNREFUSED; Windows uses its own WSAECONNREFUSED
// value (see connrefused_windows.go), where syscall.ECONNREFUSED is an
// invented placeholder that never matches a real dial error.
func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
