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
