//go:build windows

package host

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strconv"

	"github.com/MisonL/quickrelay/internal/proto"
)

// startPersistentShell runs one long-lived Administrator PowerShell.
// The console is switched to UTF-8 before any command output is read.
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
func freshExecCmd(command string) *exec.Cmd {
	return exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-Command", command)
}

// wrapShellCommand appends the sentinel line with $LASTEXITCODE. A missing
// $LASTEXITCODE (no native command ran) is reported as 0.
func wrapShellCommand(command, uuid string, seq uint64) string {
	seqStr := strconv.FormatUint(seq, 10)
	return command + "\n" +
		"Write-Output ('`n" + proto.SentinelPrefix + uuid + "_" + seqStr + "__' + $(if ($LASTEXITCODE -eq $null) {0} else {$LASTEXITCODE}))\n"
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
