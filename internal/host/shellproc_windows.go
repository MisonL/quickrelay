//go:build windows

package host

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strconv"
)

// startPersistentShell runs one long-lived Administrator PowerShell. The
// console is switched to UTF-8 before any command output is read.
func startPersistentShell() (*persistentShell, error) {
	cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-Command", "-")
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
		return nil, fmt.Errorf("host: start powershell: %w", err)
	}
	if _, err := io.WriteString(stdin, "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"); err != nil {
		killProcessTree(cmd)
		return nil, fmt.Errorf("host: powershell utf8 preamble: %w", err)
	}
	return &persistentShell{
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewReader(stdout),
		stderr: bufio.NewReader(stderr),
	}, nil
}

// freshExecCmd builds a one-shot PowerShell command for the exec request.
// The process exit code follows the same dual semantics as the persistent
// shell sentinel: a native command's $LASTEXITCODE, otherwise $? mapped to
// 0/1.
func freshExecCmd(command string) *exec.Cmd {
	script := "$global:LASTEXITCODE = $null\n" + command + "\n" + psExitPrelude + "exit $__qr_exit\n"
	return exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-Command", script)
}

// psExitPrelude captures both exit-code semantics immediately after the
// command: $? for cmdlets, $LASTEXITCODE for native programs.
const psExitPrelude = "$__qr_ok = $?\n" +
	"$__qr_native = $LASTEXITCODE\n" +
	"$__qr_exit = if ($null -ne $__qr_native) { $__qr_native } elseif ($__qr_ok) { 0 } else { 1 }\n"

// wrapShellCommand appends the host-owned sentinel line with $LASTEXITCODE;
// a missing $LASTEXITCODE (no native command ran) is reported as 0.
func wrapShellCommand(command, uuid string, seq uint64) string {
	seqStr := strconv.FormatUint(seq, 10)
	return "$global:LASTEXITCODE = $null\n" + command + "\n" + psExitPrelude +
		"Write-Output ('`n" + sentinelPrefix + uuid + "_" + seqStr + "__' + $__qr_exit)\n"
}

// killProcessTree kills the PowerShell process and its own child processes.
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	_ = exec.Command("taskkill", "/F", "/T", "/PID", pid).Run()
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}
