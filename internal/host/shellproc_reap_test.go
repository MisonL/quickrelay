package host

// Item 209 pins the single-reaper contract of the fresh-command kill paths.
//
// killProcessTree used to end with cmd.Process.Wait(), reaping the pid before
// the caller's exec.Cmd.Wait ran. That second wait cannot recover the status
// (Go returns a plain "wait: no child processes"/EINVAL-style error from the
// already-released Process, never an *exec.ExitError, and leaves
// cmd.ProcessState nil), so every caller that turns the wait error into an
// exit code reported 1 for commands whose process had genuinely exited with a
// different code or died from a signal - the fresh path at runFresh's
// cmd.Wait, the killed-shell code at exitCode(sh.waitExit()) - and
// sshService.killActive, documented to "never wait for the processes",
// blocked on each kill until the child was reaped. These tests run the real
// product path (trackActive + killActive + cmd.Wait) and pin that
// killProcessTree kills only: the exit status reaches exec.Cmd.Wait intact.

import (
	"bufio"
	"errors"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// exit42ReadinessMargin covers the gap between the child printing its
// readiness line and the exit syscall running. The shell executes both as
// builtins back to back (no fork in between), so the real gap is microseconds;
// the margin absorbs scheduling hiccups on a loaded runner. If it were ever
// too short the kill would land on the still-running child and this test would
// see the signal status instead of 42, which fails loudly rather than
// silently - it cannot pass for the wrong reason.
const exit42ReadinessMargin = 1500 * time.Millisecond

// startExit42Child starts a command that prints a readiness line on stdout and
// then exits with status 42, in the same process shape the product's fresh
// commands have (own process group on POSIX so killProcessTree's group kill
// targets the child, never the test process).
func startExit42Child(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := oneShotProbeCmd("echo ready; exit 42", "echo ready&& exit 42")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil && !strings.Contains(line, "ready") {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("child never reported readiness: line %q err %v", line, err)
	}
	time.Sleep(exit42ReadinessMargin)
	return cmd
}

// startRunningChild starts a command that stays alive well past the test, like
// a hung production command mid-session.
func startRunningChild(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := oneShotProbeCmd("exec sleep 60", "ping -n 120 127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	// Give the child a moment to actually be running: killing it in the fork/exec
	// window would report a start failure instead of exercising the kill path.
	time.Sleep(200 * time.Millisecond)
	return cmd
}

// oneShotProbeCmd builds the POSIX and Windows shapes of one probe command and
// puts the POSIX child in its own process group, mirroring freshExecCmd. The
// Windows build has no Setpgid field (the tree kill there is taskkill /T), so
// the field is set by name exactly like testproc.setpgidAttr does.
func oneShotProbeCmd(posixLine, windowsLine string) *exec.Cmd {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd.exe", "/c", windowsLine)
		return cmd
	}
	cmd = exec.Command("/bin/sh", "-c", posixLine)
	attr := &syscall.SysProcAttr{}
	if field := reflect.ValueOf(attr).Elem().FieldByName("Setpgid"); field.IsValid() && field.Kind() == reflect.Bool {
		field.SetBool(true)
	}
	cmd.SysProcAttr = attr
	return cmd
}

// waitExitError asserts exec.Cmd.Wait saw a real process status: after
// killProcessTree the caller's Wait must be the first and only reap, so the
// error carries an *exec.ExitError with a non-nil ProcessState. The pre-fix
// double reap fails this assertion with a plain already-released error and a
// nil ProcessState, which is how the exit code got squashed to 1.
func waitExitError(t *testing.T, cmd *exec.Cmd) *exec.ExitError {
	t.Helper()
	err := cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("cmd.Wait after killActive = %v (ProcessState nil: %v): want *exec.ExitError - killProcessTree reaped the pid itself, so the caller's Wait lost the real status and exitCode() degraded it to 1", err, cmd.ProcessState == nil)
	}
	return exitErr
}

// TestKillActiveAfterNaturalExitKeepsRealCode covers the race a session
// teardown hits when a fresh command has already exited: the tracked process
// is killed and then reaped by the handler's cmd.Wait, and the reported code
// must stay the child's real exit code (42), not the double-reap fallback 1.
func TestKillActiveAfterNaturalExitKeepsRealCode(t *testing.T) {
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
	cmd := startExit42Child(t)
	svc.trackActive(cmd)
	svc.killActive()
	exitErr := waitExitError(t, cmd)
	if got := exitCode(exitErr); got != 42 {
		t.Fatalf("killed-after-exit exit code = %d, want the real 42 (err %v)", got, exitErr)
	}
}

// TestKillActiveRunningChildKeepsKillStatus covers the command that is killed
// mid-run: the caller's cmd.Wait must see the kill itself. On POSIX that is a
// signal death (no exit code: exitCode() reports -1, and the double reap
// wrongly reported 1). On Windows an externally terminated process carries a
// termination status rather than a POSIX signal, so the pinned facts there are
// the *exec.ExitError (real ProcessState) and that the process is reported as
// finished; the numeric code is the platform's termination convention.
func TestKillActiveRunningChildKeepsKillStatus(t *testing.T) {
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
	cmd := startRunningChild(t)
	svc.trackActive(cmd)
	svc.killActive()
	exitErr := waitExitError(t, cmd)
	if runtime.GOOS == "windows" {
		if !exitErr.Exited() {
			t.Fatalf("killed child state = %q, want a terminated process status (err %v)", exitErr.ProcessState, exitErr)
		}
		t.Logf("windows termination exit code after taskkill/Kill: %d", exitCode(exitErr))
		return
	}
	if exitErr.Exited() {
		t.Fatalf("killed child state = %q, want death by signal (err %v)", exitErr.ProcessState, exitErr)
	}
	if got := exitCode(exitErr); got != -1 {
		t.Fatalf("killed child exit code = %d, want -1 for a signal death (err %v)", got, exitErr)
	}
}
