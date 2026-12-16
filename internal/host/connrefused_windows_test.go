//go:build windows

package host

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// testConnRefusedErr returns the platform error a refused TCP dial wraps:
// WSAECONNREFUSED (10061), not syscall.ECONNREFUSED.
func testConnRefusedErr() error { return syscall.Errno(10061) }

// TestIsConnRefusedWindowsWSAECONNREFUSED pins the Windows matching: a real
// dial failure wraps Errno(10061), which syscall.ECONNREFUSED does not match.
func TestIsConnRefusedWindowsWSAECONNREFUSED(t *testing.T) {
	wrapped := &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.Errno(10061)}}
	if !isConnRefused(wrapped) {
		t.Fatal("isConnRefused did not match WSAECONNREFUSED (10061)")
	}
	var permanent *permanentConnectError
	if err := dialFailure(wrapped, nil); !errors.As(err, &permanent) {
		t.Fatalf("dialFailure(WSAECONNREFUSED) = %v, want permanentConnectError", err)
	}
	if isConnRefused(errors.New("unrelated")) {
		t.Fatal("isConnRefused matched an unrelated error")
	}
}
