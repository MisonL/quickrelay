//go:build !windows

package host

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestElevationArgs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sudo assertions; Windows uses the UAC manifest")
	}
	args := ElevationArgs("/opt/quickrelay/host", []string{"--server", "https://relay.test", "--session-ttl", "10m"}, 4242)
	if len(args) < 5 || args[0] != "sudo" {
		t.Fatalf("ElevationArgs = %v, want a sudo relaunch", args)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--") || !strings.Contains(joined, "/opt/quickrelay/host") {
		t.Fatalf("ElevationArgs = %v, missing separator or executable", args)
	}
	tail := args[len(args)-4:]
	want := []string{"--server", "https://relay.test", "--session-ttl", "10m"}
	for i := range want {
		if tail[i] != want[i] {
			t.Fatalf("ElevationArgs trailing args = %v, want %v", tail, want)
		}
	}
}

func TestIsElevatedMatchesEUID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX euid semantics")
	}
	want := os.Geteuid() == 0
	if IsElevated() != want {
		t.Fatalf("IsElevated() = %v, euid==0 is %v", IsElevated(), want)
	}
}

// TestExitCodeError pins the child-exit propagation used to avoid the
// misleading "sudo relaunch failed" line (D3 P2-4 / P2-3).
// TestExitCodeForNormalizesSignaledChild pins the exit-status normalization:
// a child killed by a signal reports ExitCode() == -1, and os.Exit(-1) would
// become 255; the parent should exit 128+signal instead.
func TestExitCodeForNormalizesSignaledChild(t *testing.T) {
	cmd := exec.Command("sh", "-c", "kill -TERM $$")
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected an ExitError, got %v", err)
	}
	if got, want := exitCodeFor(exitErr), 128+int(syscall.SIGTERM); got != want {
		t.Fatalf("exitCodeFor(signaled child) = %d, want %d", got, want)
	}
}

func TestExitCodeErrorCarriesCode(t *testing.T) {
	err := &ExitCodeError{Code: 2}
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != 2 {
		t.Fatalf("ExitCodeError = %v, code %d", err, exitErr.Code)
	}
}
