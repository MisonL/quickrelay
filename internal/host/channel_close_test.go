//go:build !windows

package host

import (
	"encoding/json"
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

// TestInterruptedCommandsClearAuditPending pins the interrupted-command audit
// contract: every command whose shell channel is closed mid-run (agent Ctrl-C)
// leaves a pending start record on the relay, and if the host never reports an
// outcome the relay's per-session cap (64) fills up and refuses every later
// command, pausing the whole session. The host must report an unknown result
// with a reason while the session is still alive, so the record is settled and
// the next command still executes.
func TestInterruptedCommandsClearAuditPending(t *testing.T) {
	rig := newSecureRig(t)
	client := dialSSHClient(t, rig)

	pidDir := t.TempDir()
	const interrupts = 64
	for i := 0; i < interrupts; i++ {
		shell := openShellOn(t, client)
		pidPath := filepath.Join(pidDir, strconv.Itoa(i))
		shell.send(t, uint64(i+1), "sh -c 'echo $$ > "+pidPath+"; exec sleep 30'", false)
		pid := waitForPIDFile(t, pidPath)
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
		if err := syscall.Kill(pid, 0); err != nil {
			t.Fatalf("cycle %d: command pid %d not running before close: %v", i+1, pid, err)
		}
		if err := shell.sess.Close(); err != nil {
			t.Fatalf("cycle %d: close shell channel: %v", i+1, err)
		}
	}

	// The 65th start must not be refused: with the pending records still open
	// the relay would reply cmd-error and the host would hard-pause the session.
	shell := openShellOn(t, client)
	shell.seq = interrupts // command ids are session-wide; continue after 1..64
	reply := shell.run(t, "echo after-interrupts", false)
	if reply.exit != 0 || !strings.Contains(reply.stdout, "after-interrupts") {
		t.Fatalf("command after %d interrupts = exit %d stdout %q", interrupts, reply.exit, reply.stdout)
	}

	// Each interrupted command is settled as an unknown result with a reason
	// (not left for a close sweep that never comes while the session lives).
	// The agent sees the final done response before the relay has confirmed the
	// result record (the host releases the request while waiting for the ack),
	// so poll for the last record instead of checking once.
	deadline := time.Now().Add(5 * time.Second)
	for {
		starts, results, unknowns := rig.audit.counts()
		if starts == interrupts+1 && results == interrupts+1 && unknowns == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit counts = %d starts / %d results / %d unknowns, want %d / %d / 0",
				starts, results, unknowns, interrupts+1, interrupts+1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The interrupted commands are matched by their command id, not by their
	// position in the list: every interrupted command runs on its own channel
	// and the host reports the outcome when that channel closes, so a later
	// command's result can be written before an earlier one's. The order of
	// the records says nothing about which command they belong to.
	resultsByID := make(map[uint64]json.RawMessage)
	for _, raw := range rig.audit.commandResults() {
		var f auditFrame
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("decode command result: %v", err)
		}
		resultsByID[f.ID] = raw
	}
	for id := uint64(1); id <= interrupts; id++ {
		raw, ok := resultsByID[id]
		if !ok {
			t.Fatalf("interrupted command %d has no result record", id)
		}
		if !strings.Contains(string(raw), `"status":"unknown"`) {
			t.Fatalf("interrupted result %d lacks status unknown: %s", id, raw)
		}
		if !strings.Contains(string(raw), `"reason":"命令被中断"`) {
			t.Fatalf("interrupted result %d lacks the reason: %s", id, raw)
		}
	}
}
