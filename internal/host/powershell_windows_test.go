//go:build windows

package host

import (
	"io"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// resetConsoleCodePage switches the console shared by this test process and
// its child PowerShell processes to the Chinese ANSI code page (936/GBK) and
// restores the original code pages when the test ends. The code page belongs
// to the console, not to this process alone: every process attached to the
// same console shares it, so an earlier PowerShell run that switched it to
// UTF-8 would otherwise make the next test pass by accident. The fix must work
// from a clean CP 936. Tests skip when the console cannot be switched (no
// console attached, or code page 936 not installed) rather than silently run
// on the wrong code page.
func resetConsoleCodePage(t *testing.T) {
	t.Helper()
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getIn := kernel32.NewProc("GetConsoleCP")
	getOut := kernel32.NewProc("GetConsoleOutputCP")
	setIn := kernel32.NewProc("SetConsoleCP")
	setOut := kernel32.NewProc("SetConsoleOutputCP")
	origIn, _, _ := getIn.Call()
	origOut, _, _ := getOut.Call()
	if origIn == 0 || origOut == 0 {
		// GetConsoleCP/GetConsoleOutputCP return 0 without an attached console;
		// without the original values there is nothing safe to restore.
		t.Skipf("cannot read the console code page (GetConsoleCP=%d, GetConsoleOutputCP=%d; no console attached?)", origIn, origOut)
	}
	// t.Cleanup runs after the test function's own defers, so the child
	// PowerShell processes are already gone when the code page is restored.
	t.Cleanup(func() {
		_, _, _ = setIn.Call(origIn)
		_, _, _ = setOut.Call(origOut)
	})
	if r1, _, err := setIn.Call(936); r1 == 0 {
		t.Skipf("SetConsoleCP(936) failed (needs a console with code page 936): %v", err)
	}
	if r1, _, err := setOut.Call(936); r1 == 0 {
		t.Skipf("SetConsoleOutputCP(936) failed (needs a console with code page 936): %v", err)
	}
}

// TestWindowsPersistentPowerShellEncodingAndExitCodes drives the real
// powershell.exe persistent shell from a clean CP 936 console. Before the fix
// the interactive stdin reader added $Error records (a clean cmdlet reported
// exit 1) and decoded the host's UTF-8 commands as GBK (Chinese arrived as
// mojibake); multi-line commands were silently dropped by `-Command -`.
func TestWindowsPersistentPowerShellEncodingAndExitCodes(t *testing.T) {
	resetConsoleCodePage(t)
	svc := &sshService{}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	// stopPersistentShell is the production teardown: it kills the tree,
	// closes stdin and hands the console code page back.
	defer svc.stopPersistentShell(sh)
	go func() { _, _ = io.Copy(io.Discard, sh.stderr) }()

	cases := []struct {
		name     string
		command  string
		wantOut  string
		wantExit int
	}{
		{name: "cmdlet success exits zero", command: "echo hello", wantOut: "hello", wantExit: 0},
		{name: "chinese cmdlet output", command: `Write-Output "你好"`, wantOut: "你好", wantExit: 0},
		{name: "native non-zero exit passes through", command: "cmd /c exit 7", wantExit: 7},
		{name: "native zero exit", command: "cmd /c exit 0", wantExit: 0},
		{name: "chinese native output", command: "cmd /c echo 中文", wantOut: "中文", wantExit: 0},
		{name: "write-error exits one", command: `Write-Error "boom"`, wantExit: 1},
		{name: "cmdlet failure followed by success exits one", command: `Get-Item "C:\quickrelay-no-such-path"; Write-Output ok`, wantOut: "ok", wantExit: 1},
		{name: "native failure followed by success keeps native exit", command: "cmd /c exit 3; Write-Output ok", wantOut: "ok", wantExit: 3},
		{name: "multiline block runs", command: "if ($true) {\nWrite-Output ml\n}", wantOut: "ml", wantExit: 0},
		{name: "here-string runs", command: "$s = @'\nline one\n中文行\n'@\nWrite-Output $s", wantOut: "中文行", wantExit: 0},
		{name: "variable set persists", command: "$QR_TEST_VAR = 42", wantExit: 0},
		{name: "variable read in next command", command: `Write-Output "var=$QR_TEST_VAR"`, wantOut: "var=42", wantExit: 0},
		{name: "function persists across commands", command: `function Get-QrGreeting { param($n) "hi $n" }`, wantExit: 0},
		{name: "function call in next command", command: "Get-QrGreeting 世界", wantOut: "hi 世界", wantExit: 0},
		{name: "syntax error exits one", command: "if (", wantExit: 1},
		{name: "shell survives syntax error", command: "echo recovered", wantOut: "recovered", wantExit: 0},
		{name: "throw exits one", command: `throw "boom"`, wantExit: 1},
		{name: "shell survives throw", command: "echo alive", wantOut: "alive", wantExit: 0},
		// A command that reads stdin must not consume the wrapper's own
		// following lines: the command block runs with [Console]::In swapped to
		// the null reader (POSIX wrapper's `</dev/null` counterpart), and the
		// host's own stdin reader keeps working after the restore.
		{name: "clean command reading stdin still reports sentinel", command: "[Console]::In.ReadToEnd() | Out-Null; Write-Output hi", wantOut: "hi", wantExit: 0},
		{name: "command reading stdin sees EOF", command: `$x = [Console]::In.ReadToEnd(); Write-Output ("len=" + $x.Length)`, wantOut: "len=0", wantExit: 0},
		{name: "failing command reading stdin exits one", command: "Write-Error boom; [Console]::In.ReadToEnd() | Out-Null", wantExit: 1},
		{name: "shell still usable after a stdin read", command: "echo after-stdin", wantOut: "after-stdin", wantExit: 0},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runShellCommandWithin(t, sh, "win-test", uint64(i+1), tc.command, 30*time.Second)
			if res.exit != tc.wantExit {
				t.Fatalf("exit = %d, want %d (output %q)", res.exit, tc.wantExit, res.output)
			}
			if tc.wantOut != "" && !strings.Contains(res.output, tc.wantOut) {
				t.Fatalf("output %q lacks %q", res.output, tc.wantOut)
			}
		})
	}
}

// runWindowsFresh runs one one-shot powershell.exe command through the
// product's fresh builder under the shared freshCommandTimeout budget, keeping
// stdout and stderr apart unless combine merges them the way
// exec.Cmd.CombinedOutput does.
//
// The bound is not optional here: freshExecCmd returns a command built with
// exec.Command, so a plain Run or CombinedOutput waits for powershell.exe
// without a deadline - one shell that stays alive without exiting blocks the
// package until go test's global timeout (10m; the CI job allows 20m) and the
// run loses every other case's result. runFreshBounded kills the process tree at
// the deadline and fails with the streams the command did write; see there for
// why the rebuild under a context is needed.
func runWindowsFresh(t *testing.T, command string, combine bool) (stdout, stderr string, err error) {
	t.Helper()
	return runFreshBounded(t, freshExecCmd(command), command, combine, freshCommandTimeout)
}

// TestWindowsFreshPowerShellUTF8AndExitCodes drives the one-shot exec path
// from a clean CP 936 console. Without the UTF-8 output switch, Chinese output
// arrives as GBK bytes and is relayed as replacement characters; the exit
// codes were already correct.
func TestWindowsFreshPowerShellUTF8AndExitCodes(t *testing.T) {
	resetConsoleCodePage(t)
	cases := []struct {
		name     string
		command  string
		wantOut  string
		wantExit int
	}{
		{name: "chinese cmdlet output", command: `Write-Output "你好"`, wantOut: "你好", wantExit: 0},
		{name: "cmdlet success exits zero", command: "echo hello", wantOut: "hello", wantExit: 0},
		{name: "native non-zero exit passes through", command: "cmd /c exit 7", wantExit: 7},
		{name: "native zero exit", command: "cmd /c exit 0", wantExit: 0},
		{name: "chinese native output", command: "cmd /c echo 中文", wantOut: "中文", wantExit: 0},
		{name: "write-error exits one", command: `Write-Error "boom"`, wantExit: 1},
		{name: "multiline block runs", command: "if ($true) {\nWrite-Output ml\n}", wantOut: "ml", wantExit: 0},
		{name: "here-string runs", command: "$s = @'\nline one\n中文行\n'@\nWrite-Output $s", wantOut: "中文行", wantExit: 0},
		{name: "exit N is the process exit code", command: "exit 7", wantExit: 7},
		{name: "native non-zero exit passes through", command: "cmd /c exit 7; Write-Output done", wantOut: "done", wantExit: 7},
		// The -EncodedCommand framing drains stdin before the command runs, so a
		// command reading stdin cannot swallow the exit-code epilogue.
		{name: "clean command reading stdin exits zero", command: "[Console]::In.ReadToEnd() | Out-Null; Write-Output read-ok", wantOut: "read-ok", wantExit: 0},
		{name: "failing command reading stdin still exits one", command: "Write-Error boom; [Console]::In.ReadToEnd() | Out-Null", wantExit: 1},
		// The command text alone is near the 60 KiB protocol cap; as a
		// -Command argument it would blow the 32767-character CreateProcess
		// limit and powershell.exe would not start at all.
		{name: "near-cap command runs", command: "Write-Output '" + strings.Repeat("x", proto.MaxCommandBytes-40) + "'", wantExit: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := runWindowsFresh(t, tc.command, true)
			if exit := exitCode(err); exit != tc.wantExit {
				t.Fatalf("exit = %d, want %d (output %q)", exit, tc.wantExit, truncForLog(out))
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Fatalf("output %q lacks %q", truncForLog(out), tc.wantOut)
			}
			if tc.name == "near-cap command runs" && len(out) < proto.MaxCommandBytes-40 {
				t.Fatalf("near-cap command output carried %d bytes, want at least %d", len(out), proto.MaxCommandBytes-40)
			}
		})
	}
}

// TestWindowsFreshPowerShellFailureStderrIsReadableText pins F4 on Windows
// PowerShell 5.1: a failing one-shot command must report its error as plain
// text. A script delivered with -EncodedCommand has its error records
// serialized into the stderr stream as CLIXML ("#< CLIXML" / "<Objs ...>")
// unless the wrapper routes them to stderr as text itself, and an operator
// cannot read that XML. -OutputFormat Text is not enough here: on 5.1 it
// covers the success stream only. The cross-platform test covers pwsh 7; this
// one covers powershell.exe.
func TestWindowsFreshPowerShellFailureStderrIsReadableText(t *testing.T) {
	// No console code page preparation: the cases assert the exit code and
	// that the error text on stderr is plain ASCII text, neither of which
	// depends on the code page - and the code page setup skips when the
	// machine has no console, which would hide the stderr semantics this
	// case pins (H7).
	cases := []struct {
		name     string
		command  string
		wantExit int
		wantText string
	}{
		{name: "write-error", command: `Write-Error "boom-win"`, wantExit: 1, wantText: "boom-win"},
		{name: "throw", command: `throw "thrown-win"`, wantExit: 1, wantText: "thrown-win"},
		{name: "cmdlet failure", command: `Get-Item "C:\quickrelay-missing-win"`, wantExit: 1, wantText: "quickrelay-missing-win"},
		// A clean command must keep stderr plain as well: 5.1 puts the
		// progress records of the first module load into the same envelope.
		{name: "clean command", command: `Write-Output "ok-win"`, wantExit: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := runWindowsFresh(t, tc.command, false)
			if exit := exitCode(err); exit != tc.wantExit {
				t.Fatalf("exit = %d, want %d (stdout %q stderr %q)", exit, tc.wantExit, truncForLog(stdout), truncForLog(stderr))
			}
			if strings.HasPrefix(stderr, "#< CLIXML") || strings.Contains(stderr, "<Objs") {
				t.Fatalf("stderr is CLIXML-serialized:\n%s", truncForLog(stderr))
			}
			if tc.wantText != "" && !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("stderr lacks readable error text %q:\n%s", tc.wantText, truncForLog(stderr))
			}
		})
	}
}

// TestWindowsPersistentPowerShellExitEndsShell pins the documented tradeoff
// for `exit N` inside a persistent command: it terminates the PowerShell
// process itself. The host reports the process's own exit status for that
// command and the next request starts a fresh PowerShell process, which must
// work. Both the stdout EOF wait and cmd.Wait are bounded so a hung shell
// fails the test instead of blocking forever.
func TestWindowsPersistentPowerShellExitEndsShell(t *testing.T) {
	resetConsoleCodePage(t)
	svc := &sshService{}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	waited := false
	t.Cleanup(func() {
		if waited {
			// Production retires a shell that ended on its own; that is the
			// path that hands the console code page back here.
			svc.retirePersistentShell(sh)
			return
		}
		// The shell may still be running: stopPersistentShell is the
		// production teardown - it kills the tree, reaps it (killProcessTree
		// alone does not wait), closes stdin and releases the console code
		// page. Its report says whether the reap's Wait completed within the
		// budget; only then is ProcessState final to read (the timeout path
		// leaves the wait running in a background goroutine).
		if !svc.stopPersistentShell(sh) {
			t.Errorf("persistent shell teardown did not reap the shell within the reap budget")
		} else if sh.cmd.ProcessState == nil {
			t.Errorf("persistent shell process was not reaped by teardown: ProcessState is nil after stopPersistentShell")
		}
	})

	if _, err := io.WriteString(sh.stdin, wrapShellCommand("exit 7", "exit-test", 1)+"\n"); err != nil {
		t.Fatalf("write exit command: %v", err)
	}
	// exit 7 ends PowerShell before it can print the sentinel, so the command
	// completes by the stdout pipe closing (EOF), not by a sentinel line.
	readDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, sh.stdout)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("read shell stdout: %v", err)
		}
	case <-time.After(30 * time.Second):
		_ = sh.cmd.Process.Kill()
		t.Fatal("shell did not exit after `exit 7` (timed out waiting for stdout EOF)")
	}
	// stdout EOF means the process closed its pipe; Wait collects its exit
	// status. A watchdog kills the process if Wait itself blocks.
	waitTimer := time.AfterFunc(30*time.Second, func() { _ = sh.cmd.Process.Kill() })
	err = sh.cmd.Wait()
	timedOut := !waitTimer.Stop()
	waited = true
	if timedOut {
		t.Fatal("shell process did not exit after `exit 7` (timed out waiting for cmd.Wait)")
	}
	if exit := exitCode(err); exit != 7 {
		t.Fatalf("shell exit = %d, want 7 (err %v)", exit, err)
	}

	// The next request starts a new persistent shell, which must work.
	next, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell after exit: %v", err)
	}
	t.Cleanup(func() { svc.stopPersistentShell(next) })
	res := runShellCommandWithin(t, next, "exit-test", 2, "echo fresh", 30*time.Second)
	if res.exit != 0 || !strings.Contains(res.output, "fresh") {
		t.Fatalf("command on new shell: exit %d output %q", res.exit, res.output)
	}
}

// TestWindowsPersistentPowerShellErrorBufferFull fills the 256-entry rolling
// $Error buffer through the real powershell.exe persistent shell, then checks
// that a later failing cmdlet still reports exit 1. The old count-delta rule
// compared two 256 values and reported exit 0 for every failure after the
// buffer saturated.
func TestWindowsPersistentPowerShellErrorBufferFull(t *testing.T) {
	resetConsoleCodePage(t)
	svc := &sshService{}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	defer svc.stopPersistentShell(sh)
	go func() { _, _ = io.Copy(io.Discard, sh.stderr) }()

	// Saturate $Error (300 errors, past the 256 cap); the fill command itself
	// is expected to fail, only the state it leaves matters.
	runShellCommandWithin(t, sh, "win-full", 1, `1..300 | ForEach-Object { Get-Item ("C:\quickrelay-missing-" + $_) -ErrorAction SilentlyContinue }`, 60*time.Second)

	failing := runShellCommandWithin(t, sh, "win-full", 2, `Get-Item "C:\quickrelay-missing-after-full" -ErrorAction SilentlyContinue`, 30*time.Second)
	if failing.exit != 1 {
		t.Fatalf("failing cmdlet after the $Error buffer filled: exit = %d, want 1 (output %q)", failing.exit, failing.output)
	}
	errorThenOK := runShellCommandWithin(t, sh, "win-full", 3, `Get-Item "C:\quickrelay-missing-after-full2" -ErrorAction SilentlyContinue; Write-Output ok`, 30*time.Second)
	if errorThenOK.exit != 1 {
		t.Fatalf("error followed by success after the $Error buffer filled: exit = %d, want 1 (output %q)", errorThenOK.exit, errorThenOK.output)
	}
	clean := runShellCommandWithin(t, sh, "win-full", 4, `Write-Output clean`, 30*time.Second)
	if clean.exit != 0 {
		t.Fatalf("clean command after the $Error buffer filled: exit = %d, want 0 (output %q)", clean.exit, clean.output)
	}
}

// TestWindowsPersistentShellRestoresConsoleCodePage pins the console output
// code page restore. The persistent PowerShell switches the console shared
// with the host to UTF-8 in its preamble; once the shell is gone (killed at
// teardown, or ended by `exit N`) the host must put the original code page
// back. Before the fix the console stayed on 65001 after the session ended.
func TestWindowsPersistentShellRestoresConsoleCodePage(t *testing.T) {
	resetConsoleCodePage(t)
	before := (winConsoleCodePage{}).current()
	if before == 0 || before == utf8ConsoleOutputCP {
		t.Skipf("console output code page is %d; cannot observe a restore", before)
	}
	svc := &sshService{}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	// Register the teardown before the first assertion: a failing assertion
	// below must not leave a live PowerShell holding the shared console. The
	// normal path still stops the shell explicitly, so it can check the code
	// page the stop restored.
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			svc.stopPersistentShell(sh)
		}
	})
	res := runShellCommandWithin(t, sh, "win-cp", 1, "Write-Output ok", 30*time.Second)
	if res.exit != 0 {
		t.Fatalf("command exit = %d, want 0 (output %q)", res.exit, res.output)
	}
	if got := (winConsoleCodePage{}).current(); got != utf8ConsoleOutputCP {
		t.Fatalf("console output code page with the shell alive = %d, want %d", got, utf8ConsoleOutputCP)
	}
	svc.stopPersistentShell(sh)
	stopped = true
	if got := (winConsoleCodePage{}).current(); got != before {
		t.Fatalf("console output code page after teardown = %d, want %d restored", got, before)
	}
}

// TestWindowsPowerShellNativeStderrIsNotAFailure pins G6 on Windows
// PowerShell 5.1: a native command that writes to stderr but exits 0 is a
// successful command. 5.1 turns the native stderr into a NativeCommandError
// record and flips $?, so the wrapper has to tell that diagnostic apart from
// a real PowerShell error (cmdlet failure, throw) and let the native exit
// code decide. Before the fix the diagnostic was reported as a failure.
func TestWindowsPowerShellNativeStderrIsNotAFailure(t *testing.T) {
	// No console code page preparation here: this case is about the exit
	// code and the plain-text stderr, both ASCII, and the code page setup
	// skips when the machine has no console - a skip would hide the very
	// semantics this case pins (H7).
	const diagnostic = "qr-native-diagnostic"
	// cmd /c writes the diagnostic to stderr and exits 0.
	command := `cmd /c "echo ` + diagnostic + ` 1>&2 & exit /b 0"`

	t.Run("fresh", func(t *testing.T) {
		stdout, stderr, err := runWindowsFresh(t, command, false)
		if exit := exitCode(err); exit != 0 {
			t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, truncForLog(stdout), truncForLog(stderr))
		}
		if strings.HasPrefix(stderr, "#< CLIXML") || strings.Contains(stderr, "<Objs") {
			t.Fatalf("stderr is CLIXML-serialized:\n%s", truncForLog(stderr))
		}
		if !strings.Contains(stderr, diagnostic) {
			t.Fatalf("stderr lacks the native diagnostic %q:\n%s", diagnostic, truncForLog(stderr))
		}
	})

	t.Run("persistent", func(t *testing.T) {
		svc := &sshService{}
		sh, err := startPersistentShell()
		if err != nil {
			t.Fatalf("startPersistentShell: %v", err)
		}
		stopped := false
		t.Cleanup(func() {
			if !stopped {
				svc.stopPersistentShell(sh)
			}
		})
		// The stderr reader runs in the background, so the buffer it writes
		// has to be safe to read while it runs.
		errBuf := &lockedBuffer{}
		stderrDone := make(chan struct{})
		go func() {
			defer close(stderrDone)
			_, _ = io.Copy(errBuf, sh.stderr)
		}()
		res := runShellCommandWithin(t, sh, "win-native-stderr", 1, command, 30*time.Second)
		// Stop the shell and wait for the stderr reader to finish before
		// asserting: the test must not leave a background reader behind, and
		// the reader is the only writer of the buffer.
		svc.stopPersistentShell(sh)
		stopped = true
		select {
		case <-stderrDone:
		case <-time.After(10 * time.Second):
			t.Fatal("the stderr reader did not stop after the shell was stopped")
		}
		if res.exit != 0 {
			t.Fatalf("exit = %d, want 0 (output %q stderr %q)", res.exit, res.output, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), diagnostic) {
			t.Fatalf("stderr lacks the native diagnostic %q:\n%s", diagnostic, errBuf.String())
		}
	})
}

// TestWindowsPowerShellSilentlyIgnoredFailureAfterNativeSuccess pins the same
// exit-code boundary (H3) on Windows PowerShell 5.1: a native command that
// succeeded, followed by a statement that failed with -ErrorAction Ignore,
// is still reported as a success. The ignored error leaves no trace in
// $Error, and the native exit code stays authoritative.
func TestWindowsPowerShellSilentlyIgnoredFailureAfterNativeSuccess(t *testing.T) {
	// No console code page preparation: this case is about the exit code
	// (H7).
	command := `cmd /c exit 0; Get-Item "C:\quickrelay-missing-h3" -ErrorAction Ignore`

	stdout, stderr, err := runWindowsFresh(t, command, false)
	if exit := exitCode(err); exit != 0 {
		t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, truncForLog(stdout), truncForLog(stderr))
	}
	if strings.Contains(stderr, "quickrelay-missing-h3") {
		t.Fatalf("stderr carries the ignored error text:\n%s", truncForLog(stderr))
	}
}

// runWindowsPersistentWithStderr runs one command in a fresh persistent
// powershell.exe shell and returns the result plus everything the shell wrote
// to stderr. The stderr reader runs in the background, so it writes through
// lockedBuffer and the shell is stopped (and the reader drained) before the
// buffer is read.
func runWindowsPersistentWithStderr(t *testing.T, command string, timeout time.Duration) (shellResult, string) {
	t.Helper()
	svc := &sshService{}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			svc.stopPersistentShell(sh)
		}
	})
	errBuf := &lockedBuffer{}
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(errBuf, sh.stderr)
	}()
	res := runShellCommandWithin(t, sh, "win-flood", 1, command, timeout)
	// Stop the shell and wait for the stderr reader to finish before
	// asserting: the test must not leave a background reader behind, and the
	// reader is the only writer of the buffer.
	svc.stopPersistentShell(sh)
	stopped = true
	select {
	case <-stderrDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the stderr reader did not stop after the shell was stopped")
	}
	return res, errBuf.String()
}

// TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood pins H6 on Windows
// PowerShell 5.1: a real PowerShell error must stay visible when the native
// command's stderr - merged into the error stream - fills $Error with
// NativeCommandError records and $Error keeps only the last 256 of them, so
// 300 lines of native diagnostics push the real error out of the buffer. A
// rule that only counts $Error would call this command a success.
//
// Only a merged native stderr produces those records. The fresh wrapper
// merges it (2>&1); the persistent wrapper does not, so in a persistent
// session only a command that merges it itself (2>&1) can flood $Error. Both
// shapes are exercised below.
func TestWindowsPowerShellRealErrorSurvivesNativeStderrFlood(t *testing.T) {
	// No console code page preparation: this case is about the exit code
	// (H7).
	command := `Write-Error "real-boom"; cmd /c "for /l %i in (1,1,300) do @echo noise 1>&2"`

	t.Run("fresh", func(t *testing.T) {
		stdout, stderr, err := runWindowsFresh(t, command, false)
		if exit := exitCode(err); exit != 1 {
			t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, truncForLog(stdout), truncForLog(stderr))
		}
		if !strings.Contains(stderr, "real-boom") {
			t.Fatalf("stderr lacks the real error text:\n%s", truncForLog(stderr))
		}
	})

	// The persistent wrapper is the default mode for an agent command. It
	// does not merge the native stderr, so this unmerged shape alone does not
	// flood $Error on 5.1: it passed even without the -ErrorVariable capture
	// (four-round CI c081ef4: native=0, still=1). It is kept as the control.
	t.Run("persistent/unmerged stderr", func(t *testing.T) {
		res, stderr := runWindowsPersistentWithStderr(t, command, 60*time.Second)
		if res.exit != 1 {
			t.Fatalf("exit = %d, want 1 (output %q stderr %q)", res.exit, res.output, stderr)
		}
		if !strings.Contains(stderr, "real-boom") {
			t.Fatalf("stderr lacks the real error text:\n%s", stderr)
		}
	})

	// The shape that does flood $Error in a persistent session is the
	// command's own 2>&1: the native stderr becomes NativeCommandError
	// records and pushes the real error out of the 256-entry buffer. Only the
	// -ErrorVariable capture still sees it, so this shape pins the capture
	// (K4; it is the persistent counterpart of the fresh case above).
	t.Run("persistent/command merges stderr", func(t *testing.T) {
		merged := `Write-Error "real-boom"; cmd /c "for /l %i in (1,1,300) do @echo noise 1>&2" 2>&1 | Out-Null`
		res, stderr := runWindowsPersistentWithStderr(t, merged, 60*time.Second)
		if res.exit != 1 {
			t.Fatalf("exit = %d, want 1 (output %q stderr %q)", res.exit, res.output, stderr)
		}
		if !strings.Contains(stderr, "real-boom") {
			t.Fatalf("stderr lacks the real error text:\n%s", stderr)
		}
	})
}

// TestWindowsPowerShellErrorCountSurvivesAUserAssignment pins J1 on the
// real powershell.exe: the exit-code rules read a global counter, and a
// command can assign to it. The persistent wrapper recomputes that counter
// from the error records it collected after the command ran, so the
// assignment cannot reach the next command of the session - and it cannot
// fail the command that made it either.
func TestWindowsPowerShellErrorCountSurvivesAUserAssignment(t *testing.T) {
	// No console code page preparation: this case is about the exit code.
	svc := &sshService{}
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	defer svc.stopPersistentShell(sh)
	go func() { _, _ = io.Copy(io.Discard, sh.stderr) }()

	for i, assign := range []string{
		"$global:__qr_real_errors = 5",
		"$global:__qr_caught = 5",
	} {
		res := runShellCommandWithin(t, sh, "win-assign", uint64(i*2+1), assign, 30*time.Second)
		if res.exit != 0 {
			t.Fatalf("the assigning command exited %d, want 0 (output %q)", res.exit, res.output)
		}
		clean := runShellCommandWithin(t, sh, "win-assign", uint64(i*2+2), "Write-Output clean", 30*time.Second)
		if clean.exit != 0 {
			t.Fatalf("the command after the assignment exited %d, want 0 (output %q)", clean.exit, clean.output)
		}
	}
}

// TestWindowsPowerShellNativeStderrFloodsTheErrorBuffer pins the premise the
// exit-code rules rest on: on Windows PowerShell 5.1 the native command's
// stderr - merged into the error stream, which the fresh wrapper does -
// becomes NativeCommandError records in $Error, and $Error keeps only the
// last 256 of them. A real error that came before the flood is therefore no
// longer in the buffer - which is why the wrapper counts the real errors
// where they happen instead of reading $Error at the end.
//
// The command below records a real error, floods the buffer with the native
// command's stderr and then reports whether the real error is still in
// $Error. The wrapper's own count still sees it, so the command fails.
func TestWindowsPowerShellNativeStderrFloodsTheErrorBuffer(t *testing.T) {
	// No console code page preparation: this case is about the exit code.
	command := `Write-Error "real-boom"; cmd /c "for /l %i in (1,1,300) do @echo noise 1>&2"; ` +
		`Write-Output ("still=" + @($Error | Where-Object { $_.Exception.Message -eq 'real-boom' }).Count)`

	stdout, stderr, err := runWindowsFresh(t, command, false)
	if exit := exitCode(err); exit != 1 {
		t.Fatalf("exit = %d, want 1 (stdout %q stderr %q)", exit, truncForLog(stdout), truncForLog(stderr))
	}
	if !strings.Contains(stdout, "still=0") {
		t.Fatalf("the real error is still in $Error after the flood: %q", truncForLog(stdout))
	}
}

// TestWindowsPowerShellNativeStderrReachesTheErrorBuffer pins the premise
// the exit-code rules rest on: on Windows PowerShell 5.1 the native
// command's stderr - merged into the error stream, which the fresh wrapper
// does - becomes NativeCommandError records in $Error, so a command's own
// diagnostics can fill the 256-entry buffer. pwsh 7 builds the same
// NativeCommandError record for a merged stderr but does not put it in
// $Error; only 5.1 puts it there, and only the fresh wrapper merges the
// native stderr (the persistent wrapper leaves it alone), which is why the
// flood happens on 5.1 in the fresh mode.
//
// The command below runs a native command that writes to stderr and then
// reports how many NativeCommandError records ended up in $Error.
func TestWindowsPowerShellNativeStderrReachesTheErrorBuffer(t *testing.T) {
	// No console code page preparation: this case is about the error set.
	command := `cmd /c "echo native-diag 1>&2"; ` +
		`Write-Output ("native=" + @($Error | Where-Object { $_.FullyQualifiedErrorId -like 'NativeCommandError*' }).Count)`

	stdout, stderr, err := runWindowsFresh(t, command, false)
	if exit := exitCode(err); exit != 0 {
		t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", exit, truncForLog(stdout), truncForLog(stderr))
	}
	if strings.Contains(stdout, "native=0") {
		t.Fatalf("the native stderr did not reach $Error: %q", truncForLog(stdout))
	}
}
