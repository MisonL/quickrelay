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
// blocked on each kill until the child was reaped. These tests build their
// probes with freshExecCmd, the product's own fresh-command constructor - so
// POSIX runs the configured shell in its own process group and Windows runs
// the PowerShell fresh wrapper - and drive trackActive + killActive + the
// handler's cmd.Wait (or runFresh itself) on that process: they pin that
// killProcessTree kills only, and that the exit status reaches the one
// exec.Cmd.Wait intact.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"runtime"
	"strings"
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

// exit42ChildCommand prints a readiness line and exits with status 42, written
// in the language freshExecCmd runs it in: $SHELL -c on POSIX, the PowerShell
// fresh wrapper on Windows.
func exit42ChildCommand() string {
	if runtime.GOOS == "windows" {
		return "Write-Output ready; exit 42"
	}
	return "echo ready; exit 42"
}

// runningChildCommand stays alive well past the test, like a hung production
// command mid-session.
func runningChildCommand() string {
	if runtime.GOOS == "windows" {
		return "Start-Sleep -Seconds 60"
	}
	return "exec sleep 60"
}

// startExit42Child starts a command that prints a readiness line on stdout and
// then exits with status 42, through freshExecCmd: the exact constructor
// runFresh calls, so the child has the product's process shape (own process
// group on POSIX so killProcessTree's group kill targets the child, never the
// test process; the PowerShell fresh wrapper on Windows).
func startExit42Child(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := freshExecCmd(exit42ChildCommand())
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

// startRunningChild starts a command that stays alive well past the test.
func startRunningChild(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := freshExecCmd(runningChildCommand())
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	// Give the child a moment to actually be running: killing it in the fork/exec
	// window would report a start failure instead of exercising the kill path.
	time.Sleep(200 * time.Millisecond)
	return cmd
}

// startExit42ChildManaged is startExit42Child through the product's own start path
// (startCommand), so the command is inside the platform's reclamation scope and its
// job or process group can be handed to a session. Readiness is taken from the
// child's stdout rather than from a fixed sleep: on a loaded runner PowerShell can
// take longer than any margin, and a kill that lands on a command that has not
// reached its exit yet proves nothing about the finished-command path.
func startExit42ChildManaged(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := freshExecCmd(exit42ChildCommand())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := startCommand(cmd); err != nil {
		t.Fatalf("start child through the product's start path: %v", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil && !strings.Contains(line, "ready") {
		killProcessTree(cmd)
		_ = cmd.Wait()
		t.Fatalf("child never reported readiness: line %q err %v", line, err)
	}
	time.Sleep(exit42ReadinessMargin)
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
// mid-run: the child is alive when killActive runs, and the caller's cmd.Wait
// must see the kill itself. On POSIX that is a signal death (no exit code:
// exitCode() reports -1, and the double reap wrongly reported 1). On Windows an
// externally terminated process carries a termination status rather than a POSIX
// signal, and the documented convention of 1 (docs/known-limitations.md) is
// asserted numerically: what runFresh hands the agent and what the audit口径
// relies on.
//
// Which kill produces that 1 here matters, and the R1 mutation run settled it. The
// command is started with cmd.Start, not startCommand, so it never got a job object:
// the status this case pins comes from killProcessTree's fallback cmd.Process.Kill(),
// which TerminateProcess ends with 1. jobTerminateExitCode is not observable from this
// case at all - changing it from 1 to 2 on the mutation branch left this case green. The
// job path's own status is pinned by TestJobTerminateReportsDocumentedExitCode, which
// terminates the command's job without the fallback Kill.
//
// The liveness pair matters most on Windows, where the termination code is
// the same 1 a command's own `exit 1` produces: without processGone on both
// sides of the kill, a probe that died on its own before killActive would
// satisfy the same assertions. processGone(pid) checks the pid without
// reaping: alive before the kill, gone once killActive and Wait are done.
func TestKillActiveRunningChildKeepsKillStatus(t *testing.T) {
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
	cmd := startRunningChild(t)
	svc.trackActive(cmd)
	pid := cmd.Process.Pid
	aliveBeforeKill := !processGone(pid)
	svc.killActive()
	exitErr := waitExitError(t, cmd)
	if !aliveBeforeKill {
		t.Fatalf("child pid %d was already gone before killActive: the probe did not stay alive, so the kill status proves nothing", pid)
	}
	if !processGone(pid) {
		t.Fatalf("child pid %d is still alive after killActive and cmd.Wait returned; killActive must kill the tree and the caller's Wait must reap it", pid)
	}
	if runtime.GOOS == "windows" {
		if !exitErr.Exited() {
			t.Fatalf("killed child state = %q, want a terminated process status (err %v)", exitErr.ProcessState, exitErr)
		}
		// The literal 1, not jobTerminateExitCode: see the header. What this case
		// guards is that killing a running command reports a terminated status of 1
		// rather than degrading to a signal death or to exitCode()'s fallback, and
		// that the probe really was killed rather than having exited on its own -
		// the processGone pair above is what tells those apart.
		if got := exitCode(exitErr); got != 1 {
			t.Fatalf("windows termination exit code after killActive = %d, want the documented 1: a different value changes what runFresh reports for a command the session tore down", got)
		}
		t.Logf("windows termination exit code after killActive: %d", exitCode(exitErr))
		return
	}
	if exitErr.Exited() {
		t.Fatalf("killed child state = %q, want death by signal (err %v)", exitErr.ProcessState, exitErr)
	}
	if got := exitCode(exitErr); got != -1 {
		t.Fatalf("killed child exit code = %d, want -1 for a signal death (err %v)", got, exitErr)
	}
}

// waitTracked waits for the service to record one running process and returns
// its pid.
func waitTracked(t *testing.T, svc *sshService) int {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		svc.procMu.Lock()
		for cmd := range svc.procs {
			if cmd.Process != nil {
				pid := cmd.Process.Pid
				svc.procMu.Unlock()
				return pid
			}
		}
		svc.procMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("runFresh never tracked a child process within 15s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRunFreshKilledByKillActiveReportsSignalDeath drives the agent-facing
// path end to end: a fresh command is running under the real runFresh handler
// when session teardown calls killActive. runFresh must then report exit -1
// (the POSIX signal-death value exitCode derives from the *exec.ExitError)
// with aborted=false - readDone stays open, killActive is teardown, not a
// peer-side Ctrl-C - and encode that -1 in the Done frame the agent reads.
//
// This case is POSIX-only: the -1 it asserts is the value exitCode derives from a
// POSIX signal death, and a Windows process killed there reports the platform
// termination status instead (1, indistinguishable from a command's own `exit 1`), so
// the skip is not a hole in the Windows coverage. The Windows half of that same claim is
// pinned by two cases: TestKillActiveRunningChildKeepsKillStatus asserts the numeric 1
// for a command killActive ends, and TestJobTerminateReportsDocumentedExitCode pins the
// status the job-object kill leaves on the process - the path runFresh actually starts its
// commands through. What is not asserted end to end on Windows is the Done frame, because
// the -1 it would carry is a POSIX number; the exit code underneath it is pinned.
func TestRunFreshKilledByKillActiveReportsSignalDeath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX-only case: it asserts the -1 that exitCode gives for a POSIX signal death; the Windows kill status is asserted by TestKillActiveRunningChildKeepsKillStatus and the job termination code by TestJobTerminateReportsDocumentedExitCode")
	}
	svc := &sshService{ctx: context.Background(), procs: make(map[*exec.Cmd]struct{})}
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	readDone := make(chan struct{})
	type freshResult struct {
		exit    int
		aborted bool
	}
	done := make(chan freshResult, 1)
	go func() {
		exit, aborted := svc.runFresh(shellRequest{ID: 7, Cmd: runningChildCommand(), Fresh: true}, enc, readDone)
		done <- freshResult{exit: exit, aborted: aborted}
	}()
	pid := waitTracked(t, svc)
	aliveBeforeKill := !processGone(pid)
	svc.killActive()
	var res freshResult
	select {
	case res = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("runFresh did not return within 15s after killActive")
	}
	if !aliveBeforeKill {
		t.Fatalf("fresh child pid %d was already gone before killActive: the probe did not stay alive", pid)
	}
	if res.aborted {
		t.Fatal("runFresh reported aborted=true after killActive; aborted is reserved for readDone (the peer closed the shell channel), killActive only kills the process")
	}
	if res.exit != -1 {
		t.Fatalf("runFresh exit after killActive = %d, want -1 for a signal death", res.exit)
	}
	var last shellResponse
	for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var resp shellResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("encoded response line %q is not JSON: %v", line, err)
		}
		last = resp
	}
	if !last.Done || last.ID != 7 || last.Exit != -1 {
		t.Fatalf("last response frame = %+v, want done=true id=7 exit=-1", last)
	}
}
