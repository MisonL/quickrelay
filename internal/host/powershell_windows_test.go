//go:build windows

package host

import (
	"io"
	"strings"
	"testing"
	"time"
)

// TestWindowsPersistentPowerShellEncodingAndExitCodes drives the real
// powershell.exe persistent shell on the machine's console code page. On a
// Chinese Windows console every case failed before the fix: the interactive
// stdin reader added $Error records (a clean cmdlet reported exit 1) and
// decoded the host's UTF-8 commands as GBK (Chinese arrived as mojibake).
func TestWindowsPersistentPowerShellEncodingAndExitCodes(t *testing.T) {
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

// TestWindowsFreshPowerShellUTF8AndExitCodes drives the one-shot exec path.
// Without the UTF-8 output switch, Chinese output arrives as GBK bytes and is
// relayed as replacement characters; the exit codes were already correct.
func TestWindowsFreshPowerShellUTF8AndExitCodes(t *testing.T) {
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
