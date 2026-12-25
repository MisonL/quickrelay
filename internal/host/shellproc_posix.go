//go:build !windows

package host

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/MisonL/quickrelay/internal/msg"
	"syscall"
)

// posixShells are the shells whose redirection syntax the sentinel wrapper
// relies on: `exec 9>&1` duplicates stdout onto fd 9 and `printf … >&9` writes
// the end-of-command sentinel there. csh/tcsh read `>&` as "stdout and stderr
// to the file" rather than as an fd number, and other shells (fish, xonsh, …)
// have their own syntax, so for them the sentinel never arrives and the first
// exec hangs until the shell channel dies. Anything not on this list falls back
// to /bin/sh.
var posixShells = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ksh": true, "mksh": true,
	"pdksh": true, "lksh": true, "zsh": true, "posh": true, "yash": true,
}

// shellPath picks the shell for exec requests: $SHELL when its program name is
// a POSIX shell the wrapper can drive, otherwise /bin/sh. rejected is the
// $SHELL value that was ignored, so the caller can tell the user rather than
// silently dropping their chosen shell.
func shellPath() (path, rejected string) {
	shell := os.Getenv("SHELL")
	if shell == "" {
		return "/bin/sh", ""
	}
	if posixShells[strings.ToLower(filepath.Base(shell))] {
		return shell, ""
	}
	return "/bin/sh", shell
}

// shellFallbackNotice reports an ignored $SHELL for the session log and the
// host window. Non-POSIX shells cannot run the sentinel wrapper, so the
// fallback is announced once instead of surfacing later as a hung command.
func shellFallbackNotice() string {
	if _, rejected := shellPath(); rejected != "" {
		return msg.HostShellFallback(rejected)
	}
	return ""
}

// startPersistentShell runs one long-lived shell process per session.
func startPersistentShell() (*persistentShell, error) {
	shell, _ := shellPath()
	cmd := exec.Command(shell)
	cmd.SysProcAttr = shellProcAttr()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("host: shell stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("host: shell stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("host: shell stderr: %w", err)
	}
	releaseCP := consoleCodePages.acquire()
	if err := startCommand(cmd); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		releaseCP()
		return nil, fmt.Errorf("host: start shell: %w", err)
	}
	// Duplicate the shell's stdout onto fd 9 before any command runs: the
	// wrapper writes the end-of-command sentinel there, so a command that
	// redirects fd 1 (for example "exec 1>&2") cannot move the sentinel to
	// stderr (leaking the session marker to the agent) or away from the host's
	// stdout reader (hanging the command and every command after it).
	if _, err := io.WriteString(stdin, "exec 9>&1\n"); err != nil {
		killProcessTree(cmd)
		reapCommand(cmd, shellReapTimeout)
		releaseCP()
		return nil, fmt.Errorf("host: shell sentinel fd preamble: %w", err)
	}
	return &persistentShell{
		cmd:              cmd,
		stdin:            stdin,
		stdout:           bufio.NewReader(stdout),
		stderr:           bufio.NewReader(stderr),
		releaseConsoleCP: releaseCP,
	}, nil
}

// freshExecCmd builds a one-shot shell command for the exec request.
func freshExecCmd(command string) *exec.Cmd {
	shell, _ := shellPath()
	cmd := exec.Command(shell, "-c", command)
	cmd.SysProcAttr = shellProcAttr()
	return cmd
}

// wrapShellCommand runs the command with stdin redirected to /dev/null and
// appends the host-owned sentinel line carrying the exit status.
//
// The eval wrapper runs with stdin redirected so a command that reads stdin
// does not accidentally consume the wrapper line that follows (which carries
// the session marker and sequence number) and end itself early. This is not a
// security boundary against the command itself: shells keep the original stdin
// on a saved descriptor (bash/zsh/sh expose it as /dev/fd/10), so a command
// that deliberately reads it can still reach the marker. The exec protocol has
// no stdin, so /dev/null loses nothing; eval keeps shell state (cd, variables,
// functions) across commands. The sentinel goes to fd 9, the duplicate of the
// original stdout that startPersistentShell took before any command ran, so
// redirecting fd 1 cannot leak it to stderr or hide it from the host.
func wrapShellCommand(command, uuid string, seq uint64) string {
	return "eval " + shellSingleQuote(command) + " </dev/null\n" +
		"printf '\\n" + sentinelPrefix + "%s_%d__%s\\n' '" + uuid + "' '" +
		strconv.FormatUint(seq, 10) + "' \"$?\" >&9\n"
}

// shellSingleQuote quotes s as one POSIX shell word, closing the quote,
// escaping an embedded single quote with a backslash, and reopening it.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// killProcessTree kills the shell and every child in its process group. It
// does NOT reap: the caller owns the one and only exec.Cmd.Wait for the cmd
// (directly or through reapCommand). A Process.Wait here released the pid
// early, so that caller's Wait came back "wait: no child processes" with a nil
// ProcessState - runFresh then reported exit code 1 for commands that had
// really exited with another code or died from a signal, and killActive
// (whose contract is to never wait) blocked here on a child stuck in an
// uninterruptible syscall.
//
// Known boundary (pre-existing, not addressed by item 209): the group signal
// targets -pgid unconditionally. When the caller's shell was already reaped
// by an earlier Wait (waitExit wins the CAS, then a deferred teardown calls
// this), the pid may have been reused by an unrelated process group and the
// SIGKILL would hit it. Process.Kill is safe on a released Process (Go's done
// flag skips the syscall); the raw group kill is not. A ProcessState shortcut
// is not a correct narrowing either: a shell that exited on its own can still
// leave grandchildren alive in its group. Left for a follow-up - Windows closed
// its equivalent boundary in item 225 entry 3 by reclaiming through a job handle
// instead of a pid, and POSIX has no job object to do that with.
//
// What item 225 entry 3 did change here is the host-killed path, and only on
// Linux: shellProcAttr arms Pdeathsig, so a host that is force-killed or crashes
// takes the command's own process with it instead of orphaning it. On macOS
// there is no such arm, so an orphaned shell keeps running there by design and
// is written up in docs/known-limitations.md.
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pgid, err := syscall.Getpgid(pid); err == nil {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
	_ = cmd.Process.Kill()
}
