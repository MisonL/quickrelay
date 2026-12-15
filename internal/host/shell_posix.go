//go:build !windows

package host

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/MisonL/quickrelay/internal/proto"
)

func shellPath() string {
	if shell := os.Getenv("SHELL"); shell != "" {
		return shell
	}
	return "/bin/sh"
}

// startPersistentShell runs one interactive shell process per session.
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

// wrapShellCommand appends the sentinel line that reports the exit status.
func wrapShellCommand(command, uuid string, seq uint64) string {
	return command +
		"\nprintf '\\n" + proto.SentinelPrefix + "%s_%d__%s\\n' '" + uuid + "' '" +
		strconv.FormatUint(seq, 10) + "' \"$?\"\n"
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
