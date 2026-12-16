//go:build !windows

package host

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// waitForPIDFile polls until the command has written its PID to path.
func waitForPIDFile(t *testing.T, path string) int {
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

// waitForProcessGone polls kill(pid, 0) until the process no longer exists.
func waitForProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("remote command pid %d is still alive after the shell channel closed", pid)
}

// TestShellChannelCloseKillsPersistentCommand covers the agent Ctrl-C path on
// the host: the agent interrupts by closing the shell channel, and the host
// must kill the running command tree immediately instead of waiting for the
// shell to reach the sentinel line.
func TestShellChannelCloseKillsPersistentCommand(t *testing.T) {
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	pidPath := filepath.Join(t.TempDir(), "pid")
	shell.send(t, 1, "sh -c 'echo $$ > "+pidPath+"; exec sleep 30'", false)
	pid := waitForPIDFile(t, pidPath)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("remote command pid %d is not running before close: %v", pid, err)
	}

	if err := shell.sess.Close(); err != nil {
		t.Fatalf("close shell channel: %v", err)
	}
	waitForProcessGone(t, pid)
}

// TestShellChannelCloseKillsFreshCommand is the same contract for a fresh
// exec request: closing the channel aborts the command tree.
func TestShellChannelCloseKillsFreshCommand(t *testing.T) {
	rig := newSecureRig(t)
	shell := dialShell(t, rig)

	pidPath := filepath.Join(t.TempDir(), "pid")
	shell.send(t, 1, "sh -c 'echo $$ > "+pidPath+"; exec sleep 30'", true)
	pid := waitForPIDFile(t, pidPath)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("remote command pid %d is not running before close: %v", pid, err)
	}

	if err := shell.sess.Close(); err != nil {
		t.Fatalf("close shell channel: %v", err)
	}
	waitForProcessGone(t, pid)
}
