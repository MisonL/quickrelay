package testproc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// posixOnly guards the sh/python fixtures below; Windows CI only needs the
// package to compile (the product bound itself is exercised there through the
// caller sites).
func posixOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh fixture")
	}
}

// TestRunQuietKillsHangingTree pins the core bound (item 202): a command that
// never exits must come back within budget + killGrace (Windows only) +
// DefaultGrace with TimedOut set, and the same-group sibling it spawned must
// die with it - Process.Kill alone would leave that sibling holding the pipes
// forever.
func TestRunQuietKillsHangingTree(t *testing.T) {
	posixOnly(t)
	// Unique sentinel argument so pgrep only matches this fixture.
	marker := fmt.Sprintf("sleep %d", 610000+os.Getpid()%100000)
	start := time.Now()
	res := RunQuiet(Options{Budget: time.Second}, "/bin/sh", "-c", marker+" & "+marker)
	elapsed := time.Since(start)
	if !res.TimedOut {
		t.Fatalf("hanging command did not report TimedOut (err %v after %s)", res.Err, elapsed)
	}
	// 1s budget + 3s DefaultGrace (the POSIX group kill is a direct syscall,
	// no killGrace), plus scheduler slack.
	if elapsed > 8*time.Second {
		t.Fatalf("bounded run took %s, want within budget+graces", elapsed)
	}
	if _, err := exec.LookPath("pgrep"); err == nil {
		if out, err := exec.Command("pgrep", "-f", marker).Output(); err == nil && len(out) > 0 {
			t.Fatalf("tree kill left the group sibling alive: %s", out)
		}
	}
}

// TestRunQuietWaitDelayCapsPipeHold pins the WaitDelay half: a holder that
// leaves its process group (python os.setsid before the exec) escapes the
// group kill yet keeps this run's stdout pipe write end open after the child
// dies, so only the grace on Wait can bound the call. The fixture self-expires
// after 30s so a surviving holder never outlives the suite.
func TestRunQuietWaitDelayCapsPipeHold(t *testing.T) {
	posixOnly(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed; the setsid holder fixture needs it")
	}
	holder := python + ` -I -c 'import os; os.setsid(); os.execv("/bin/sleep", ["sleep", "30"])'`
	start := time.Now()
	res := RunQuiet(Options{Budget: time.Second, Grace: time.Second}, "/bin/sh", "-c", holder+" & sleep 600")
	elapsed := time.Since(start)
	if res.Err == nil {
		t.Fatal("pipe-holding run returned no error")
	}
	if !res.TimedOut {
		t.Fatalf("deadline run did not report TimedOut (err %v)", res.Err)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("wait was not capped by budget+grace: %s elapsed", elapsed)
	}
}

// TestExitCodePassthrough checks the bound never swallows ordinary exits.
func TestExitCodePassthrough(t *testing.T) {
	posixOnly(t)
	res := RunQuiet(Options{Budget: 10 * time.Second}, "/bin/sh", "-c", "echo hi; exit 7")
	if res.TimedOut {
		t.Fatal("quick exit misclassified as timeout")
	}
	if got := res.ExitCode(); got != 7 {
		t.Fatalf("ExitCode = %d, want 7 (err %v)", got, res.Err)
	}
	if !strings.Contains(string(res.Stdout), "hi") {
		t.Fatalf("stdout = %q, want the echoed marker", res.Stdout)
	}
}

// TestRunQuietCapturesStreamsWithoutProcessFailure pins that a successful run
// keeps stdout and stderr apart, so callers migrating from Output and
// CombinedOutput keep their assertion inputs.
func TestRunQuietCapturesStreamsWithoutProcessFailure(t *testing.T) {
	posixOnly(t)
	res := RunQuiet(Options{Budget: 10 * time.Second}, "/bin/sh", "-c", "echo to-out; echo to-err >&2")
	if res.Err != nil {
		t.Fatalf("clean run errored: %v", res.Err)
	}
	if !strings.Contains(string(res.Stdout), "to-out") || strings.Contains(string(res.Stdout), "to-err") {
		t.Fatalf("stdout = %q", res.Stdout)
	}
	if !strings.Contains(string(res.Stderr), "to-err") {
		t.Fatalf("stderr = %q", res.Stderr)
	}
}

// TestTailUTF8NeverSplitsARune checks the diagnostic truncation cannot emit a
// partial Chinese rune at the cut.
func TestTailUTF8NeverSplitsARune(t *testing.T) {
	in := []byte(strings.Repeat("甲乙丙丁戊", 100))
	for _, max := range []int{1, 2, 3, 4, 5, 7, 14, 2001} {
		out := tailUTF8(in, max)
		if len(out) > max {
			t.Fatalf("tail(%d) returned %d bytes", max, len(out))
		}
		if len(out) > 0 && out[0]&0xC0 == 0x80 {
			t.Fatalf("tail(%d) starts mid-rune: % x", max, out[:min(4, len(out))])
		}
	}
}

// TestKilledRunReportsHowItWasStopped pins the timeout diagnostic wording:
// a run whose group kill succeeded reports the tree kill, and the message for
// the fallback (no own process group, or a failed Windows taskkill) names the
// direct-child-only path instead of claiming the tree died. The fallback
// branch is asserted on the pure killDescription result because forcing it
// live would need Setpgid to fail for a bounded run, which the test cannot
// provoke without touching the global process environment. The POSIX tree
// kill is a direct syscall now, so no external tool (pkill) is looked up or
// needed.
func TestKilledRunReportsHowItWasStopped(t *testing.T) {
	posixOnly(t)
	run := RunQuiet(Options{Budget: 500 * time.Millisecond}, "/bin/sh", "-c", "sleep 424242 & sleep 424242")
	if !run.TimedOut {
		t.Fatalf("plain hang did not report TimedOut (err %v)", run.Err)
	}
	if !run.TreeKilled {
		t.Fatal("plain hang reported TreeKilled=false under the direct process-group kill")
	}
	if got := run.killDescription(); got != "process tree killed" {
		t.Fatalf("killDescription = %q", got)
	}
	if got := run.ExitCode(); got != -1 {
		t.Fatalf("killed run ExitCode = %d, want -1", got)
	}
	if got := (Result{TreeKilled: false}).killDescription(); got != "direct child kill only: no own process group, or tree-kill failed" {
		t.Fatalf("fallback killDescription = %q", got)
	}
}

// TestKillProcessGroupSkipsNonLeaderPid pins the safety rule carried over
// from #45: a pid that is not its own process group leader shares the test
// process's own group, so killProcessGroup must neither signal that group nor
// claim a tree kill - it returns errNoOwnGroup and the child keeps running.
// "Keeps running" is checked with Wait4 + WNOHANG (waitprobe_unix_test.go),
// not with Process.Signal(syscall.Signal(0)): a SIGKILLed child that nobody
// has reaped yet is a zombie and a zombie still answers kill(pid, 0) with
// success on both Linux and macOS, so the signal probe would also pass for an
// implementation that degraded to killing only the direct child.
func TestKillProcessGroupSkipsNonLeaderPid(t *testing.T) {
	posixOnly(t)
	// Started without Setpgid, so it inherits this test's process group: its
	// pid is not the group id, the "not a leader" shape.
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() {
		// Either the child is still running (Kill then reap it) or Wait4 in the
		// probe already reaped it, in which case both calls fail harmlessly
		// with "process already finished" / ECHILD. Neither error is a
		// finding here, so both are ignored.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	err := killProcessGroup(cmd.Process.Pid)
	if !errors.Is(err, errNoOwnGroup) {
		t.Fatalf("killProcessGroup on a non-leader pid = %v, want errNoOwnGroup", err)
	}
	// 200ms of zero WNOHANG results: enough for a queued SIGKILL to land (the
	// probe polls every 5ms), short enough not to slow the suite.
	running, status, probeErr := childStillRunning(cmd.Process.Pid, 200*time.Millisecond)
	if probeErr != nil {
		t.Fatalf("Wait4 probe on the non-leader child: %v", probeErr)
	}
	if !running {
		t.Fatalf("non-leader child was killed by killProcessGroup (%s); only the group kill is allowed to reach it", status)
	}
}
