//go:build !windows

package host

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// IsElevated reports whether the process already runs as root.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// ElevationArgs builds the sudo relaunch command for the current binary.
func ElevationArgs(exe string, args []string) []string {
	out := []string{"sudo", "-p", "[QuickRelay] 需要管理员权限，请输入本机密码：", "--", exe}
	return append(out, args...)
}

// EnsureElevated relaunches the host through sudo when it is not root. It
// returns handled=true when the caller should exit and let the elevated child
// continue. A child that ran and exited non-zero is reported as an
// ExitCodeError so the parent propagates that code without a misleading
// "sudo relaunch failed" line; only a sudo that could not be started at all
// comes back as an ordinary error.
func EnsureElevated(args []string) (bool, error) {
	if IsElevated() {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("host: resolve executable: %w", err)
	}
	argv := ElevationArgs(exe, args)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			// The child ran and reported its own reason; propagate its code.
			return true, &ExitCodeError{Code: exitCodeFor(exitErr)}
		}
		// sudo itself could not be started (not installed, no tty, ...).
		return false, fmt.Errorf("host: 无法启动提权程序 sudo：%w", err)
	}
	return true, nil
}

// exitCodeFor normalizes a child's exit status. A child killed by a signal
// reports ExitCode() == -1, which os.Exit would turn into 255; map it to the
// conventional 128+signal instead.
func exitCodeFor(exitErr *exec.ExitError) int {
	code := exitErr.ExitCode()
	if code >= 0 {
		return code
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}
