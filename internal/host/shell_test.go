package host

import (
	"io"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sentinelLine renders the marker line body for one command and exit code.
func sentinelLine(uuid string, seq uint64, exit int) string {
	var b strings.Builder
	b.WriteString(sentinelPrefix)
	b.WriteString(uuid)
	b.WriteByte('_')
	b.WriteString(strconv.FormatUint(seq, 10))
	b.WriteString("__")
	b.WriteString(strconv.Itoa(exit))
	return b.String()
}

func TestParseSentinelLine(t *testing.T) {
	line := sentinelLine("deadbeef", 7, 3)
	seq, exit, ok := parseSentinelLine(line+"\r\n", "deadbeef")
	if !ok || seq != 7 || exit != 3 {
		t.Fatalf("ParseSentinelLine(%q) = %d, %d, %v; want 7, 3, true", line, seq, exit, ok)
	}
	if _, _, ok := parseSentinelLine("hello world", "deadbeef"); ok {
		t.Fatal("ParseSentinelLine accepted a plain output line")
	}
	if _, _, ok := parseSentinelLine(sentinelLine("otheruuid", 7, 3), "deadbeef"); ok {
		t.Fatal("ParseSentinelLine accepted a sentinel with a different session marker")
	}
	if _, _, ok := parseSentinelLine(sentinelPrefix+"deadbeef_7__0", "deadbeef"); !ok {
		t.Fatal("ParseSentinelLine rejected a well-formed sentinel")
	}
}

type shellResult struct {
	output string
	exit   int
}

func runShellCommand(t *testing.T, sh *persistentShell, uuid string, seq uint64, command string) shellResult {
	t.Helper()
	return runShellCommandWithin(t, sh, uuid, seq, command, 5*time.Second)
}

// runShellCommandWithin is runShellCommand with a caller-chosen timeout, for
// shells whose cold start is slower than a POSIX shell (powershell.exe).
func runShellCommandWithin(t *testing.T, sh *persistentShell, uuid string, seq uint64, command string, timeout time.Duration) shellResult {
	t.Helper()
	if _, err := io.WriteString(sh.stdin, wrapShellCommand(command, uuid, seq)+"\n"); err != nil {
		t.Fatalf("write command: %v", err)
	}
	type lineResult struct {
		output string
		exit   int
		err    error
	}
	done := make(chan lineResult, 1)
	go func() {
		var out strings.Builder
		for {
			line, err := sh.stdout.ReadString('\n')
			if line != "" {
				if gotSeq, exit, ok := parseSentinelLine(line, uuid); ok && gotSeq == seq {
					done <- lineResult{output: out.String(), exit: exit}
					return
				}
				out.WriteString(line)
			}
			if err != nil {
				done <- lineResult{output: out.String(), err: err}
				return
			}
		}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("read shell output: %v (output %q)", res.err, res.output)
		}
		return shellResult{output: res.output, exit: res.exit}
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for sentinel of command %q", command)
	}
	return shellResult{}
}

// stopTestPersistentShell tears a test's persistent shell down the way the
// session loop does. killProcessTree only kills (the single-reap contract);
// a bare `defer killProcessTree(sh.cmd)` left the shell unreaped - a zombie on
// POSIX - and its three pipe ends open until the test binary exited.
// stopPersistentShell reports whether its Wait completed within the reap
// budget; only then is cmd.ProcessState final, so the ProcessState check runs
// after that synchronization instead of racing the reap goroutine on the
// timeout path (a -race probe with a tiny shellReapTimeout reproduces the
// race: Wait writes ProcessState in the background goroutine while this
// assertion reads it).
func stopTestPersistentShell(t *testing.T, sh *persistentShell) {
	t.Helper()
	svc := &sshService{}
	if !svc.stopPersistentShell(sh) {
		t.Fatal("persistent shell teardown did not reap the shell within the reap budget")
	}
	if sh.cmd.ProcessState == nil {
		t.Errorf("persistent shell process was not reaped by teardown: ProcessState is nil after stopPersistentShell")
	}
}

func TestPersistentShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions; Windows shell is covered on a real machine")
	}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	defer stopTestPersistentShell(t, sh)

	res := runShellCommand(t, sh, "testuuid", 1, "echo hello")
	if !strings.Contains(res.output, "hello") || res.exit != 0 {
		t.Fatalf("echo hello: output %q exit %d", res.output, res.exit)
	}

	res = runShellCommand(t, sh, "testuuid", 2, "false")
	if res.exit != 1 {
		t.Fatalf("false exit = %d, want 1", res.exit)
	}

	res = runShellCommand(t, sh, "testuuid", 3, "printf '中文输出\\n'")
	if !strings.Contains(res.output, "中文输出") || res.exit != 0 {
		t.Fatalf("chinese output: %q exit %d", res.output, res.exit)
	}

	res = runShellCommand(t, sh, "testuuid", 4, `echo "a 'b' c"`)
	if !strings.Contains(res.output, "a 'b' c") || res.exit != 0 {
		t.Fatalf("quoted output: %q exit %d", res.output, res.exit)
	}

	res = runShellCommand(t, sh, "testuuid", 5, "cat <<'EOF'\n第一行\nline two\nEOF")
	if !strings.Contains(res.output, "第一行") || !strings.Contains(res.output, "line two") {
		t.Fatalf("heredoc output: %q", res.output)
	}

	runShellCommand(t, sh, "testuuid", 6, "cd /tmp")
	res = runShellCommand(t, sh, "testuuid", 7, "pwd")
	if !strings.Contains(res.output, "/tmp") {
		t.Fatalf("cwd not preserved across commands: %q", res.output)
	}

	res = runShellCommand(t, sh, "testuuid", 8, "printf 'no-newline-output'")
	if !strings.Contains(res.output, "no-newline-output") {
		t.Fatalf("output without trailing newline lost: %q", res.output)
	}

	// The command's stdin is /dev/null, so read gets EOF instead of the
	// wrapper line that carries the sentinel marker and sequence number.
	res = runShellCommand(t, sh, "testuuid", 9, "read line")
	if res.exit != 1 {
		t.Fatalf("read from command stdin exit = %d, want 1 (EOF); output %q", res.exit, res.output)
	}
	res = runShellCommand(t, sh, "testuuid", 10, "read line; printf 'LINE=[%s]\\n' \"$line\"")
	if res.exit != 0 || !strings.Contains(res.output, "LINE=[]") || strings.Contains(res.output, "__QR_") {
		t.Fatalf("command read the wrapper line: exit=%d output=%q", res.exit, res.output)
	}

	// Redirecting fd 1 must not move the sentinel off the host's stdout
	// reader: the command and the next one still complete.
	res = runShellCommand(t, sh, "testuuid", 11, "exec 1>&2; true")
	if res.exit != 0 {
		t.Fatalf("exec 1>&2; true exit = %d, want 0", res.exit)
	}
	res = runShellCommand(t, sh, "testuuid", 12, "echo after-redirect >&2")
	if res.exit != 0 {
		t.Fatalf("command after stdout redirect exit = %d, want 0", res.exit)
	}
}
