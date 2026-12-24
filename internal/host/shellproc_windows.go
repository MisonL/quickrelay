//go:build windows

package host

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strconv"
)

// shellFallbackNotice is a POSIX-shell concern; PowerShell has no fd 9
// sentinel wrapper to fall back from.
func shellFallbackNotice() string { return "" }

// startPersistentShell runs one long-lived Administrator PowerShell. The
// console output is switched to UTF-8 before any command runs, and
// -NonInteractive keeps Windows PowerShell 5.1 from driving stdin through its
// interactive line reader: with a piped stdin that reader fails on every read
// and adds $Error records, turning every cmdlet success into exit 1. The
// reader also decodes stdin with the console code page, so commands travel as
// ASCII base64 lines (psWrapCommand) instead of raw UTF-8 text.
func startPersistentShell() (*persistentShell, error) {
	cmd := psCommand("-")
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
	// Take the console output code page lease before the child exists: the
	// UTF-8 preamble below switches the code page for every process sharing
	// this console, and the child cannot put it back when it is killed or
	// runs `exit N`; the host restores it once the child is gone.
	releaseCP := consoleCodePages.acquire()
	if err := cmd.Start(); err != nil {
		releaseCP()
		return nil, fmt.Errorf("host: start powershell: %w", err)
	}
	if _, err := io.WriteString(stdin, psUTF8ConsolePreamble); err != nil {
		killProcessTree(cmd)
		reapCommand(cmd, shellReapTimeout)
		releaseCP()
		return nil, fmt.Errorf("host: powershell utf8 preamble: %w", err)
	}
	return &persistentShell{
		cmd:              cmd,
		stdin:            stdin,
		stdout:           bufio.NewReader(stdout),
		stderr:           bufio.NewReader(stderr),
		releaseConsoleCP: releaseCP,
	}, nil
}

// freshExecCmd builds a one-shot PowerShell command for the exec request. The
// process exit code follows the same rules as the persistent shell sentinel: a
// native command's $LASTEXITCODE, otherwise an error recorded during the
// command or a failed final statement maps to 1. The user command goes to
// stdin rather than the command line: proto.MaxCommandBytes allows a 60 KiB
// command, which would not fit the 32767-character CreateProcess limit. Only
// the small framing script rides the command line, as -EncodedCommand (see
// psFreshCommand).
func freshExecCmd(command string) *exec.Cmd {
	return psFreshCommand("powershell.exe", command)
}

// wrapShellCommand appends the host-owned sentinel line with $LASTEXITCODE;
// a missing $LASTEXITCODE (no native command ran) is reported as 0.
func wrapShellCommand(command, uuid string, seq uint64) string {
	seqStr := strconv.FormatUint(seq, 10)
	return psWrapCommand(command, sentinelPrefix+uuid+"_"+seqStr+"__")
}

// killProcessTree kills the PowerShell process and its own child processes. It
// does NOT reap: the caller owns the one and only exec.Cmd.Wait for the cmd
// (directly or through reapCommand). A Process.Wait here released the process
// handle early, so that caller's Wait came back with an error instead of an
// *exec.ExitError and a nil ProcessState, and the exit status of a host-killed
// command was lost (runFresh degraded it to exit code 1). The Windows error
// shape is inferred from Go's os/exec_windows.go (second wait returns
// syscall.EINVAL after statusReleased); it was not measured on a Windows
// machine - the macOS equivalent is "wait: no child processes".
//
// Known boundary (pre-existing, same shape as the POSIX group kill): taskkill
// addresses the process by pid unconditionally, so if the process was already
// reaped and its pid reused the /T kill would reach an unrelated tree.
// cmd.Process.Kill is guarded by Go's done flag once the Process is released;
// taskkill is not. Left for a follow-up.
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	_ = exec.Command("taskkill", "/F", "/T", "/PID", pid).Run()
	_ = cmd.Process.Kill()
}
