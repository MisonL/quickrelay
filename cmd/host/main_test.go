package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/msg"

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

// TestHostFlagUsageIsChinese pins the host flag descriptions to Chinese, the
// same language as the agent CLI flags.
func TestHostFlagUsageIsChinese(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--help"}, &out, &errOut); code != 0 {
		t.Fatalf("--help exit = %d, want 0", code)
	}
	for _, want := range []string{"用法: host", "仅调试用", "打印解析后的服务端地址后退出", "会话寿命兜底", "审计确认的超时", "初始注册退避重试的总预算"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("host --help missing Chinese flag description %q: %q", want, errOut.String())
		}
	}
	if strings.Contains(errOut.String(), "relay") {
		t.Fatalf("host --help says \"relay\" where the term table says 服务端: %q", errOut.String())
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

// TestRunPrintServerPrintsResolvedValue pins the documented contract: the
// printed value is the effective one (an explicit --server or
// QUICKRELAY_SERVER override wins over the baked address), not the baked
// value itself — README described it as printing the baked value.
func TestRunPrintServerPrintsResolvedValue(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("https://relay.example.test")

	var out, errOut bytes.Buffer
	if got := run([]string{"--print-server", "--server", "http://127.0.0.1:9000"}, &out, &errOut); got != 0 {
		t.Fatalf("print-server with --server exit = %d, want 0 (stderr=%q)", got, errOut.String())
	}
	if out.String() != "http://127.0.0.1:9000\n" {
		t.Fatalf("print-server with --server output = %q, want the override", out.String())
	}

	t.Setenv("QUICKRELAY_SERVER", "http://127.0.0.1:9001")
	out.Reset()
	if got := run([]string{"--print-server"}, &out, &errOut); got != 0 {
		t.Fatalf("print-server with env exit = %d, want 0", got)
	}
	if out.String() != "http://127.0.0.1:9001\n" {
		t.Fatalf("print-server with env output = %q, want the env override", out.String())
	}
}

// TestRunRejectsPositionalArgs covers B9: host takes no positional arguments.
// The flag package stops at the first positional, so `host extra
// --print-server` used to silently ignore the stray argument and the flag
// after it. Any positional argument must be a usage error (exit 2) that
// names the problem instead of running a different configuration.
func TestRunRejectsPositionalArgs(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)
	setHostDefaultServerURL("https://relay.example.test")
	stubElevation(t)
	prevConnect := hostConnect
	hostConnect = func(context.Context, host.Config) (*host.Conn, error) {
		return nil, errors.New("host: injected connect failure")
	}
	t.Cleanup(func() { hostConnect = prevConnect })

	for _, args := range [][]string{
		{"extra"},
		{"--print-server", "extra"},
		{"extra", "--print-server"},
		{"--", "--print-server"},
	} {
		var out, errOut bytes.Buffer
		if got := run(args, &out, &errOut); got != 2 {
			t.Fatalf("run(%v) = %d, want 2 (stdout=%q stderr=%q)", args, got, out.String(), errOut.String())
		}
		if !strings.Contains(errOut.String(), "位置参数") {
			t.Fatalf("run(%v) stderr = %q, want a positional-argument error", args, errOut.String())
		}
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
	// A 503 response is a transient failure (cold start), so Connect retries
	// until the 150ms wake budget is exhausted (shorter than the first 500ms
	// backoff, so it returns after one attempt).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "cold start", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	var stdout, stderr bytes.Buffer
	code := run([]string{"--server", srv.URL, "--wake-budget", "150ms"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr_len=%d)", code, stderr.Len())
	}
	if !strings.Contains(stderr.String(), "未唤醒") {
		t.Fatalf("stderr missing wake-budget message")
	}
}

// TestRunRefusedConnectionFailsFast covers the permanent-error path at the CLI
// level: a refused connection exits 1 with the Chinese refusal hint instead of
// waiting out the wake budget.
func TestRunRefusedConnectionFailsFast(t *testing.T) {
	stubElevation(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"--server", "http://127.0.0.1:1", "--wake-budget", "10s"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr_len=%d)", code, stderr.Len())
	}
	if !strings.Contains(stderr.String(), "拒绝连接") {
		t.Fatalf("stderr missing the refusal hint: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "未唤醒") {
		t.Fatalf("refused connection reported a wake-budget timeout: %q", stderr.String())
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

// TestElevationArgsCarryResolvedServer pins the sudo relaunch: sudo's default
// env_reset strips QUICKRELAY_SERVER, so a host started with that variable (or
// a baked default) must hand the resolved address to the elevated child as an
// explicit --server argument; otherwise the child resolves no address at all
// and exits 2 right after prompting for the password.
func TestElevationArgsCarryResolvedServer(t *testing.T) {
	prevElevated, prevEnsure := hostIsElevated, hostEnsureElevated
	t.Cleanup(func() {
		hostIsElevated = prevElevated
		hostEnsureElevated = prevEnsure
	})
	hostIsElevated = func() bool { return false }
	var gotArgs []string
	hostEnsureElevated = func(args []string) (bool, error) {
		gotArgs = append([]string(nil), args...)
		return true, nil
	}
	serverFlag := func(args []string) string {
		server := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--server" {
				server = args[i+1]
			}
		}
		return server
	}

	saved := hostDefaultServerURL()
	defer setHostDefaultServerURL(saved)

	t.Run("env QUICKRELAY_SERVER", func(t *testing.T) {
		t.Setenv("QUICKRELAY_SERVER", "https://relay.env.example")
		setHostDefaultServerURL("")
		gotArgs = nil
		var stdout, stderr bytes.Buffer
		if code := run(nil, &stdout, &stderr); code != 0 {
			t.Fatalf("exit = %d, want 0 from the elevation launcher (stderr=%q)", code, stderr.String())
		}
		if got := serverFlag(gotArgs); got != "https://relay.env.example" {
			t.Fatalf("elevated args = %v, want --server https://relay.env.example", gotArgs)
		}
	})

	t.Run("baked default", func(t *testing.T) {
		t.Setenv("QUICKRELAY_SERVER", "")
		setHostDefaultServerURL("https://relay.baked.example")
		gotArgs = nil
		var stdout, stderr bytes.Buffer
		if code := run(nil, &stdout, &stderr); code != 0 {
			t.Fatalf("exit = %d, want 0 from the elevation launcher (stderr=%q)", code, stderr.String())
		}
		if got := serverFlag(gotArgs); got != "https://relay.baked.example" {
			t.Fatalf("elevated args = %v, want --server https://relay.baked.example", gotArgs)
		}
	})
}

// TestLauncherPIDArmsTheElevatedWatch pins the wiring between the pid the sudo
// relaunch carries and the watch that acts on it: the flag has to reach
// host.LauncherGuard with the production interval, an ordinary run must arm
// nothing, a quick-exit path must not arm anything (a stray --launcher-pid
// would otherwise be able to end a run that only prints the server address), and
// the callback must say why in the host window and end the process. The kill
// mechanism itself lives in internal/host (TestElevatedHostExitsWhenLauncherDies);
// nothing here needs sudo.
func TestLauncherPIDArmsTheElevatedWatch(t *testing.T) {
	prevElevated, prevEnsure, prevConnect := hostIsElevated, hostEnsureElevated, hostConnect
	prevGuard, prevExit, prevDefault := hostLauncherGuard, exitProcess, hostDefaultServerURL()
	t.Cleanup(func() {
		hostIsElevated, hostEnsureElevated, hostConnect = prevElevated, prevEnsure, prevConnect
		hostLauncherGuard, exitProcess = prevGuard, prevExit
		setHostDefaultServerURL(prevDefault)
	})
	hostIsElevated = func() bool { return true }
	hostEnsureElevated = func([]string) (bool, error) { return false, nil }
	hostConnect = func(context.Context, host.Config) (*host.Conn, error) {
		return nil, errors.New("host: injected connect failure")
	}
	setHostDefaultServerURL("https://relay.example.test")

	var calls, gotPID int
	var gotInterval time.Duration
	var onGone func()
	var stopped bool
	hostLauncherGuard = func(pid int, interval time.Duration, gone func()) func() {
		calls++
		gotPID, gotInterval, onGone = pid, interval, gone
		return func() { stopped = true }
	}

	// The elevated child is the one that carries the flag.
	var errOut bytes.Buffer
	if code := run([]string{"--launcher-pid", "4242"}, &bytes.Buffer{}, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1 from the injected connect failure (stderr=%q)", code, errOut.String())
	}
	if calls != 1 {
		t.Fatalf("LauncherGuard called %d times, want armed exactly once per run", calls)
	}
	if gotPID != 4242 || gotInterval != launcherGuardInterval {
		t.Fatalf("LauncherGuard(%d, %s), want the flag value 4242 and the production interval %s",
			gotPID, gotInterval, launcherGuardInterval)
	}
	if !stopped {
		t.Fatal("the run returned without stopping the watch: a finished host would leave a poller behind")
	}
	// The callback is what runs when the launcher dies. It cannot unwind to main,
	// so it prints the reason and ends the process.
	stopped = false
	exitCode := -1
	exitProcess = func(code int) { exitCode = code }
	errOut.Reset()
	onGone()
	if exitCode != 1 {
		t.Fatalf("guard callback exit code = %d, want 1", exitCode)
	}
	if line := strings.TrimSpace(errOut.String()); line != msg.HostLauncherGone() {
		t.Fatalf("guard callback line = %q, want %q", line, msg.HostLauncherGone())
	}

	// An ordinary run passes no pid and must arm nothing.
	calls, gotPID = 0, -1
	if code := run(nil, &bytes.Buffer{}, &errOut); code != 1 {
		t.Fatalf("plain run exit = %d, want 1 from the injected connect failure", code)
	}
	if calls != 1 || gotPID != 0 {
		t.Fatalf("plain run armed LauncherGuard(%d) after %d calls, want one call with pid 0 (inert)", gotPID, calls)
	}

	// A quick-exit path never reaches the watch.
	calls = 0
	if code, ran := runWithSession([]string{"--print-server", "--launcher-pid", "4242"}, &bytes.Buffer{}, &errOut); code != 0 || ran {
		t.Fatalf("print-server = (%d, %v), want (0, false)", code, ran)
	}
	if calls != 0 {
		t.Fatalf("print-server armed the watch %d times, want it armed only on the paths that keep running", calls)
	}

	// A non-numeric value fails loudly instead of quietly disabling the watch.
	if code := run([]string{"--launcher-pid", "not-a-pid"}, &bytes.Buffer{}, &errOut); code != 2 {
		t.Fatalf("--launcher-pid not-a-pid exit = %d, want 2", code)
	}
}
