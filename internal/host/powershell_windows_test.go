//go:build windows

package host

import (
	"io"
	"strings"
	"syscall"
	"testing"
	"time"
)

// resetConsoleCodePage forces the shared console back to the Chinese ANSI
// code page (936/GBK) before a test. The console code page is process-wide,
// so an earlier PowerShell run that switched it to UTF-8 would otherwise make
// the next process pass by accident; the fix must work from a clean CP 936.
func resetConsoleCodePage(t *testing.T) {
	t.Helper()
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	for _, name := range []string{"SetConsoleCP", "SetConsoleOutputCP"} {
		proc := kernel32.NewProc(name)
		if r1, _, err := proc.Call(936); r1 == 0 {
			t.Skipf("%s(936) failed (needs a console with code page 936): %v", name, err)
		}
	}
}

// TestWindowsPersistentPowerShellEncodingAndExitCodes drives the real
// powershell.exe persistent shell from a clean CP 936 console. Before the fix
// the interactive stdin reader added $Error records (a clean cmdlet reported
// exit 1) and decoded the host's UTF-8 commands as GBK (Chinese arrived as
// mojibake); multi-line commands were silently dropped by `-Command -`.
func TestWindowsPersistentPowerShellEncodingAndExitCodes(t *testing.T) {
	resetConsoleCodePage(t)
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	defer killProcessTree(sh.cmd)
	defer sh.stdin.Close()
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
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := freshExecCmd(tc.command).CombinedOutput()
			if exit := exitCode(err); exit != tc.wantExit {
				t.Fatalf("exit = %d, want %d (output %q)", exit, tc.wantExit, out)
			}
			if tc.wantOut != "" && !strings.Contains(string(out), tc.wantOut) {
				t.Fatalf("output %q lacks %q", out, tc.wantOut)
			}
		})
	}
}
