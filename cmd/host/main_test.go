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

// TestRunWithSessionReportsWhenToPause covers P2-3: quick-exit paths (help,
// --print-server, flag errors, the elevation launcher) must not hold an
// interactive Windows console open; a real run (even one that fails to
// connect) reports the session phase so the final reason stays readable.
func TestRunWithSessionReportsWhenToPause(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("")

	quick := []struct {
		name string
		args []string
		want int
	}{
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "print-server without baked url", args: []string{"--print-server"}, want: 2},
		{name: "missing baked url", args: nil, want: 2},
		{name: "unknown flag", args: []string{"--nope"}, want: 2},
	}
	for _, tc := range quick {
		var out, errOut bytes.Buffer
		code, ran := runWithSession(tc.args, &out, &errOut)
		if code != tc.want || ran {
			t.Fatalf("runWithSession(%v) = (%d, %v), want (%d, false)", tc.args, code, ran, tc.want)
		}
	}

	setHostDefaultServerURL("https://relay.example.test")
	var out, errOut bytes.Buffer
	if code, ran := runWithSession([]string{"--print-server"}, &out, &errOut); code != 0 || ran {
		t.Fatalf("print-server = (%d, %v), want (0, false)", code, ran)
	}

	// The elevation launcher exits immediately and must not pause.
	prevElevated, prevEnsure := hostIsElevated, hostEnsureElevated
	t.Cleanup(func() { hostIsElevated = prevElevated; hostEnsureElevated = prevEnsure })
	hostIsElevated = func() bool { return false }
	hostEnsureElevated = func([]string) (bool, error) { return true, nil }
	out.Reset()
	errOut.Reset()
	if code, ran := runWithSession(nil, &out, &errOut); code != 0 || ran {
		t.Fatalf("elevation launcher = (%d, %v), want (0, false)", code, ran)
	}

	// A real run that fails to connect still reports the session phase.
	hostIsElevated = func() bool { return true }
	hostEnsureElevated = func([]string) (bool, error) { return false, nil }
	prevConnect := hostConnect
	hostConnect = func(context.Context, host.Config) (*host.Conn, error) {
		return nil, errors.New("host: injected connect failure")
	}
	t.Cleanup(func() { hostConnect = prevConnect })
	out.Reset()
	errOut.Reset()
	if code, ran := runWithSession([]string{"--server", "http://127.0.0.1:1"}, &out, &errOut); code != 1 || !ran {
		t.Fatalf("connect failure = (%d, %v), want (1, true)", code, ran)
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
// ran and exited non-zero (e.g. a connect failure exit 1) makes the parent
// exit with the same code and print no second "sudo relaunch failed" line.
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
