package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/MisonL/quickrelay/internal/host"
)

func TestRunEarlyExitCodes(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("")

	cases := []struct {
		name string
		args []string
		want int
	}{
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "print-server without a baked URL", args: []string{"--print-server"}, want: 2},
		{name: "missing baked URL", args: nil, want: 2},
		{name: "unknown flag", args: []string{"--nope"}, want: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(tc.args, &out, &errOut); got != tc.want {
				t.Fatalf("run(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.want, errOut.String())
			}
		})
	}
}

func TestRunPrintsBakedServer(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("https://relay.example.test")

	var out, errOut bytes.Buffer
	if got := run([]string{"--print-server"}, &out, &errOut); got != 0 {
		t.Fatalf("print-server exit = %d, want 0 (stderr=%q)", got, errOut.String())
	}
	if out.String() != "https://relay.example.test\n" {
		t.Fatalf("print-server output = %q", out.String())
	}
}

func stubElevation(t *testing.T) {
	t.Helper()
	prevElevated, prevEnsure := hostIsElevated, hostEnsureElevated
	hostIsElevated = func() bool { return true }
	hostEnsureElevated = func([]string) (bool, error) { return false, nil }
	t.Cleanup(func() {
		hostIsElevated = prevElevated
		hostEnsureElevated = prevEnsure
	})
}

func TestRunWakeBudgetExceededExitsOne(t *testing.T) {
	stubElevation(t)
	var stdout, stderr bytes.Buffer
	// Port 1 on loopback refuses immediately; the 150ms wake budget is shorter
	// than the first 500ms backoff, so Connect returns after one attempt.
	code := run([]string{"--server", "http://127.0.0.1:1", "--wake-budget", "150ms"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr_len=%d)", code, stderr.Len())
	}
	if !strings.Contains(stderr.String(), "未唤醒") {
		t.Fatalf("stderr missing wake-budget message")
	}
}

func TestRunConnectFailureExitsOne(t *testing.T) {
	stubElevation(t)
	prev := hostConnect
	hostConnect = func(ctx context.Context, cfg host.Config) (*host.Conn, error) {
		return nil, errors.New("host: injected connect failure")
	}
	t.Cleanup(func() { hostConnect = prev })
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--server", "http://127.0.0.1:1"}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if strings.Contains(stderr.String(), "host: host:") {
		t.Fatalf("stderr repeats the host prefix: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "host: injected connect failure") {
		t.Fatalf("stderr missing the diagnostic: %q", stderr.String())
	}
}

// TestRunPropagatesElevatedChildExitCode covers D3 P2-4 / P2-3: a child that
// ran and exited non-zero (e.g. code-expired exit 1) makes the parent exit
// with the same code and print no second "sudo relaunch failed" line.
func TestRunPropagatesElevatedChildExitCode(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("https://relay.example.test")

	prevElevated, prevEnsure := hostIsElevated, hostEnsureElevated
	hostIsElevated = func() bool { return false }
	hostEnsureElevated = func([]string) (bool, error) { return true, &host.ExitCodeError{Code: 3} }
	t.Cleanup(func() { hostIsElevated = prevElevated; hostEnsureElevated = prevEnsure })

	var stdout, stderr bytes.Buffer
	code := run([]string{}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("exit code = %d, want the child's 3", code)
	}
	if strings.Contains(stderr.String(), "sudo relaunch failed") {
		t.Fatalf("misleading relaunch line printed: %q", stderr.String())
	}
}

// TestRunDeduplicatesHostPrefix covers P2-3: an error already carrying "host: "
// is not prefixed a second time.
func TestHostLineDeduplicates(t *testing.T) {
	if got := diagnosticLine(errors.New("host: dial relay: boom")); got != "host: dial relay: boom" {
		t.Fatalf("diagnosticLine(prefixed) = %q", got)
	}
	if got := diagnosticLine(errors.New("boom")); got != "host: boom" {
		t.Fatalf("diagnosticLine(plain) = %q", got)
	}
}

// TestClassifyServeEndHangup covers P2-7's user-facing line: a closed window
// prints the hangup hint and exits 0.
func TestHangupLine(t *testing.T) {
	if !strings.Contains(hangupLine, "窗口已关闭") || !strings.Contains(hangupLine, "终止") {
		t.Fatalf("hangupLine = %q", hangupLine)
	}
}
