package host

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestPowerShellExitSemantics runs the generated wrappers against a real
// PowerShell when one is installed (pwsh 7 on macOS/Linux). It is skipped
// where no PowerShell exists; Windows CI runs the equivalent through
// powershell.exe.
func TestPowerShellExitSemantics(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell semantics are covered on Windows")
	}
	missing := t.TempDir() + "/definitely-missing"
	_, bashErr := exec.LookPath("bash")

	type psCase struct {
		name    string
		prefix  string
		command string
		want    int
	}
	cases := []psCase{
		{
			name:    "clean command exits zero",
			command: "Write-Output fine",
			want:    0,
		},
		{
			name:    "cmdlet failure followed by success is non-zero",
			command: fmt.Sprintf("Get-Item '%s'; Write-Output ok", missing),
			want:    1,
		},
		{
			name:    "old errors do not leak into a clean command",
			prefix:  fmt.Sprintf("Get-Item '%s' -ErrorAction SilentlyContinue\n", missing),
			command: "Write-Output clean",
			want:    0,
		},
	}
	if bashErr == nil {
		cases = append(cases,
			psCase{
				name:    "cmdlet failure before native success stays non-zero",
				command: fmt.Sprintf("Get-Item '%s'; bash -c 'exit 0'", missing),
				want:    1,
			},
			psCase{
				name:    "native success before cmdlet failure stays non-zero",
				command: fmt.Sprintf("bash -c 'exit 0'; Get-Item '%s'", missing),
				want:    1,
			},
			psCase{
				name:    "native non-zero exit passes through",
				command: "bash -c 'exit 3'; Write-Output done",
				want:    3,
			},
		)
	}

	for i, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			sentinel := fmt.Sprintf("__QRT_%d__", i)
			script := tc.prefix + psWrapCommand(tc.command, sentinel)
			out, err := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-Command", script).CombinedOutput()
			if err != nil {
				t.Fatalf("pwsh failed: %v\n%s", err, out)
			}
			exit, ok := sentinelExit(string(out), sentinel)
			if !ok {
				t.Fatalf("no sentinel in output:\n%s", out)
			}
			if exit != tc.want {
				t.Fatalf("exit = %d, want %d\n%s", exit, tc.want, out)
			}
		})
	}
}

func sentinelExit(out, sentinel string) (int, bool) {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if !strings.HasPrefix(line, sentinel) {
			continue
		}
		exit, err := strconv.Atoi(strings.TrimPrefix(line, sentinel))
		if err != nil {
			return 0, false
		}
		return exit, true
	}
	return 0, false
}
