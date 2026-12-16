//go:build windows

package host

import (
	"errors"
	"syscall"
)

// wsaECONNREFUSED is WSAECONNREFUSED (10061). syscall.ECONNREFUSED on
// Windows is an invented value for os compatibility and does not match the
// error a real dial returns, so match the Winsock errno directly.
const wsaECONNREFUSED = syscall.Errno(10061)

// isConnRefused reports whether err wraps WSAECONNREFUSED.
func isConnRefused(err error) bool {
	return errors.Is(err, wsaECONNREFUSED)
}
