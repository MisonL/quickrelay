//go:build !windows

package host

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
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
// Unlike --server, this flag is not an operator setting, so the ordering rule
// --server follows (caller's value wins) is deliberately not used: any
// --launcher-pid already in args is dropped and ours is the only one that
// reaches the child. A caller could otherwise hand the elevated host 0 and
// disarm the watch, leaving a root process that outlives everything that could
// reach it, or hand it a pid that is about to die and make it quit on its own.
//
// A launcherPID this process cannot vouch for (<= 1) emits nothing at all rather
// than a caller-supplied value: an unarmed watch is the honest outcome, and the
// child never inherits somebody else's number.
func ElevationArgs(exe string, args []string, launcherPID int) []string {
	out := []string{"sudo", "-p", msg.HostSudoPrompt(), "--", exe}
	if launcherPID > 1 {
		out = append(out, "--launcher-pid", strconv.Itoa(launcherPID))
	}
	return append(out, withoutLauncherPID(args)...)
}

// launcherPIDFlag is the internal handoff flag ElevationArgs owns. Go's flag
// package accepts it with one or two dashes and with an = value, so every
// spelling has to be recognised before the caller's arguments are reused.
const launcherPIDFlag = "launcher-pid"

// withoutLauncherPID drops every spelling of the launcher-pid flag from args,
// including the value that belongs to the space-separated form.
//
// The value is consumed unconditionally, because that is what the child's parser does:
// package flag gives a non-bool flag the next argument as its value without looking at
// it (parseOne in $GOROOT/src/flag/flag.go), so `--launcher-pid -5` is one flag whose
// value is -5, not a flag followed by an independent token. Skipping a dash-prefixed
// value would leave that token behind, and the elevated host would stop on
// "flag provided but not defined: -5" and exit 2.
//
// Taking the following argument on trust is only safe because host takes no positional
// arguments: cmd/host's runWithSession rejects fs.NArg() > 0 (the block that prints
// msg.HostExtraArgs) and Go's flag stops parsing at the first positional, so no token
// after a stripped flag can be a positional argument in disguise. Drop that rejection
// and this strip has to be reconsidered with it.
func withoutLauncherPID(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, inlineValue := a, false
		if eq := strings.Index(a, "="); eq >= 0 {
			name, inlineValue = a[:eq], true
		}
		if strings.TrimLeft(name, "-") != launcherPIDFlag {
			out = append(out, a)
			continue
		}
		// The space-separated form consumes the following argument whatever it is
		// (see above); the `=` form carries its own value.
		if !inlineValue && i+1 < len(args) {
			i++
		}
	}
	return out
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
