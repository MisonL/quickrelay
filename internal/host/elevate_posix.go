//go:build !windows

package host

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/MisonL/quickrelay/internal/msg"
)

// IsElevated reports whether the process already runs as root.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// ElevationArgs builds the sudo relaunch command for the current binary.
// launcherPID is the pid of the process that is relaunching itself: the elevated
// child needs it to notice when that launcher dies (item 225 entry 3, see
// LauncherGuard). It travels as a flag because sudo's default env_reset strips
// environment variables - the same reason the resolved server address is passed
// as --server (see cmd/host). The value is a process id this process knows about
// itself, never operator input, and it is not echoed back in any message.
//
// The pair goes ahead of the caller's arguments so an explicitly given
// --launcher-pid further along still wins, the same ordering rule --server
// follows. A non-positive launcherPID emits nothing: the guard is then unarmed,
// which is what a host started by hand needs.
func ElevationArgs(exe string, args []string, launcherPID int) []string {
	out := []string{"sudo", "-p", msg.HostSudoPrompt(), "--", exe}
	if launcherPID > 1 {
		out = append(out, "--launcher-pid", strconv.Itoa(launcherPID))
	}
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
		return false, msg.HostResolveExe(err)
	}
	argv := ElevationArgs(exe, args, os.Getpid())
	cmd := exec.Command(argv[0], argv[1:]...)
	// Tie the sudo process itself to this one where the platform can (Linux):
	// see elevate_proc_linux.go. It does not reach the elevated host two levels
	// below sudo, which is what LauncherGuard is for.
	cmd.SysProcAttr = elevateProcAttr()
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
		return false, msg.HostSudoLaunchFailed(err)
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
