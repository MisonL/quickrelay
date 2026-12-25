//go:build windows

package host

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// windowsChildPIDCommand starts a child PowerShell process that sleeps, writes
// the child's pid to pidFile and then keeps the shell itself busy. It is the
// Windows counterpart of the POSIX "echo $$ > pid; sleep 30" probe. The path
// goes through psSingleQuote and -LiteralPath: a temp path can contain an
// apostrophe (or wildcard characters), which breaks a hand-built single-quoted
// literal or an unescaped -Path.
func windowsChildPIDCommand(pidFile string) string {
	return "$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 120' -PassThru;" +
		" Set-Content -LiteralPath " + psSingleQuote(pidFile) + " -Value $p.Id;" +
		" Start-Sleep -Seconds 120"
}

// TestWindowsChildPIDCommandApostrophePath pins the quoting of the pid-file
// path: the temp directory name contains an apostrophe, so an unescaped
// single-quoted literal would end the string early and the script would fail
// to parse (the pid file never appears). The Windows CI job runs it.
func TestWindowsChildPIDCommandApostrophePath(t *testing.T) {
	rig := newSecureRig(t)
	shell := dialShell(t, rig)
	dir := filepath.Join(t.TempDir(), "O'Brien work")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("create apostrophe temp dir: %v", err)
	}
	pidFile := filepath.Join(dir, "child.pid")
	command := windowsChildPIDCommand(pidFile)
	if !strings.Contains(command, "Set-Content -LiteralPath ") {
		t.Fatalf("windowsChildPIDCommand writes the pid file without -LiteralPath:\n%s", command)
	}
	shell.send(t, 1, command, false)

	childPID := 0
	deadline := time.Now().Add(30 * time.Second)
	var lastErr error
	for childPID == 0 {
		if raw, err := os.ReadFile(pidFile); err == nil {
			childPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		} else {
			lastErr = err
		}
		if childPID > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child pid file never appeared under an apostrophe path: %v", lastErr)
		}
		time.Sleep(100 * time.Millisecond)
	}

	_ = rig.agentWS.Close(websocket.StatusNormalClosure, "probe")
	waitServe(t, rig)
	deadline = time.Now().Add(15 * time.Second)
	for !processGone(childPID) {
		if time.Now().After(deadline) {
			t.Fatalf("child process %d survived the session teardown", childPID)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestWindowsDisconnectKillsProcessTree covers the Windows kill path end to
// end: after the agent drops the session, both the PowerShell command process
// and the child process it started must be gone (killProcessTree terminates the
// command's job object, item 225 entry 3). The POSIX test skips on Windows and the previous Windows
// processGone returned true unconditionally, so this behavior had no automated
// check at all; the Windows CI job runs it.
func TestWindowsDisconnectKillsProcessTree(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		name := "persistent"
		if fresh {
			name = "fresh"
		}
		t.Run(name, func(t *testing.T) {
			rig := newSecureRig(t)
			shell := dialShell(t, rig)
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			shell.send(t, 1, windowsChildPIDCommand(pidFile), fresh)

			childPID := 0
			deadline := time.Now().Add(30 * time.Second)
			var lastErr error
			for childPID == 0 {
				if raw, err := os.ReadFile(pidFile); err == nil {
					childPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
				} else {
					lastErr = err
				}
				if childPID > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("child pid file never appeared: %v", lastErr)
				}
				time.Sleep(100 * time.Millisecond)
			}
			if processGone(childPID) {
				t.Fatalf("child process %d is already gone before the disconnect", childPID)
			}

			_ = rig.agentWS.Close(websocket.StatusNormalClosure, "probe")
			waitServe(t, rig)

			deadline = time.Now().Add(15 * time.Second)
			for !processGone(childPID) {
				if time.Now().After(deadline) {
					t.Fatalf("child process %d survived the session teardown", childPID)
				}
				time.Sleep(200 * time.Millisecond)
			}
			waitAudit(t, rig.audit, 1, 0, 1)
		})
	}
}
