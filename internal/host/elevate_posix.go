//go:build !windows

package host

import (
	"fmt"
	"os"
	"os/exec"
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
// returns handled=true when the caller should exit and let the elevated
// child continue.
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
		return false, fmt.Errorf("host: sudo relaunch failed: %w", err)
	}
	return true, nil
}
