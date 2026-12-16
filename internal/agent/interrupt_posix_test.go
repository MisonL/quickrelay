//go:build !windows

package agent

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitForAgentPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("command did not write its pid to %s", path)
	return 0
}

func waitForAgentProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("remote command pid %d is still alive after Interrupt", pid)
}

// TestInterruptKillsRemoteCommand is the end-to-end contract for Ctrl-C:
// Interrupt closes the agent's shell channel, and the remote process must be
// gone shortly after — not merely reported as interrupted while still running.
func TestInterruptKillsRemoteCommand(t *testing.T) {
	rig := startChain(t)
	sess := connectChain(t, rig)

	pidPath := filepath.Join(t.TempDir(), "pid")
	pr, pw := io.Pipe()
	var out bytes.Buffer
	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(pr, &out) }()

	go func() {
		_, _ = io.WriteString(pw, "exec sh -c 'echo $$ > "+pidPath+"; exec sleep 30'\n")
	}()
	pid := waitForAgentPIDFile(t, pidPath)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("remote command pid %d is not running before interrupt: %v", pid, err)
	}

	sess.Interrupt()
	waitForAgentProcessGone(t, pid)

	// The session stays usable on a fresh channel after the kill.
	go func() { _, _ = io.WriteString(pw, "exec echo after-kill\n") }()
	time.Sleep(300 * time.Millisecond)
	_, _ = io.WriteString(pw, "quit\n")
	_ = pw.Close()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run after interrupt = %v, want nil (clean quit)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not finish after quit")
	}
	got := out.String()
	if !strings.Contains(got, "当前命令已中断") {
		t.Fatalf("interrupt was not reported:\n%s", got)
	}
	if !strings.Contains(got, "after-kill") {
		t.Fatalf("session was not usable after interrupt:\n%s", got)
	}
}
