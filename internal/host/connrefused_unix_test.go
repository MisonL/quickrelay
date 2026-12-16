//go:build !windows

package host

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// testConnRefusedErr returns the platform error a refused TCP dial wraps.
func testConnRefusedErr() error { return syscall.ECONNREFUSED }

func TestIsConnRefusedPOSIX(t *testing.T) {
	wrapped := &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	if !isConnRefused(wrapped) {
		t.Fatal("isConnRefused did not match ECONNREFUSED")
	}
	if isConnRefused(errors.New("unrelated")) {
		t.Fatal("isConnRefused matched an unrelated error")
	}
}
