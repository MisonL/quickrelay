//go:build !windows

package host

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

func shellPath() string {
	if shell := os.Getenv("SHELL"); shell != "" {
		return shell
	}
	return "/bin/sh"
}

// startPersistentShell runs one long-lived shell process per session.
func startPersistentShell() (*persistentShell, error) {
	cmd := exec.Command(shellPath())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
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
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("host: start shell: %w", err)
	}
	// Duplicate the shell's stdout onto fd 9 before any command runs: the
	// wrapper writes the end-of-command sentinel there, so a command that
	// redirects fd 1 (for example "exec 1>&2") cannot move the sentinel to
	// stderr (leaking the session marker to the agent) or away from the host's
	// stdout reader (hanging the command and every command after it).
	if _, err := io.WriteString(stdin, "exec 9>&1\n"); err != nil {
		killProcessTree(cmd)
		return nil, fmt.Errorf("host: shell sentinel fd preamble: %w", err)
	}
	return &persistentShell{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReader(stdout),
		stderr: bufio.NewReader(stderr),
	}, nil
}

// freshExecCmd builds a one-shot shell command for the exec request.
func freshExecCmd(command string) *exec.Cmd {
	cmd := exec.Command(shellPath(), "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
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

// killProcessTree kills the shell and every child in its process group.
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pgid, err := syscall.Getpgid(pid); err == nil {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}
