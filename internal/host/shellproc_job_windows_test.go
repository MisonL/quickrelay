//go:build windows

package host

// Item 225 entry 3 replaces the Windows tree kill (`taskkill /F /T <pid>`) with
// per-command job objects. This case pins the two properties that change shape
// and had no automated check:
//
//   - killing one command still reaches the grandchild it started (the guarantee
//     /T gave, now given by TerminateJobObject over the command's own job);
//   - it stays scoped to that command. A single job for the whole host cannot
//     hold this line: terminating it would take every command the host ever
//     started, and the host with them, which is why each command gets its own
//     job object and the host's reclamation scope is only closed at process
//     teardown.
//
// It runs through the product's own fresh handler (runFresh), so the process it
// asserts on has the product's shape. The kill is the per-command seam
// killProcessTree, the one stopPersistentShell and runFresh call.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// siblingGrace is how long the untouched command is watched after its sibling
// is killed: a job-wide terminate hits immediately, so a short window is enough
// to tell "scoped to one command" from "took the session".
const siblingGrace = 2 * time.Second

// killWaitBudget bounds the cleanup wait for the abandoned handler goroutines.
const killWaitBudget = 20 * time.Second

// TestJoinTreatsAlreadyExitedCommandAsJoined pins the outcome of a join that arrives
// too late. The command is attached to its job after CreateProcess returned, so a
// command that finished in that window is gone by the time join runs; the job then
// has nothing to hold, and the old answer was an error. startCommand propagates that
// error verbatim, so the caller reported a command that had run successfully as a
// start failure (runFresh: exit 127 with error text) and killed a process that had
// already exited on its own.
//
// The case drives join directly because the window it reproduces cannot be hit
// reliably through startCommand from the outside: join runs on the same goroutine
// microseconds after Start, so reaching it with a finished process would mean racing
// the child against the parent rather than testing anything. startCommand's handling
// of the join result is one line below this call and is covered by reading it.
func TestJoinTreatsAlreadyExitedCommandAsJoined(t *testing.T) {
	cmd := freshExecCmd("exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the command: %v", err)
	}
	pid := cmd.Process.Pid
	// Wait is the product's own reaper here, so the process is finished and
	// collected before join is asked about it.
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the command meant to exit with 0 did not: %v", err)
	}
	handle, err := newKillOnCloseJob("test-join")
	if err != nil {
		t.Fatalf("create the test job: %v", err)
	}
	job := &procJob{handle: handle}
	t.Cleanup(job.terminateAndClose)

	if err := job.join(pid); err != nil {
		t.Fatalf("join(%d) after the process exited = %v, want nil: a command that already finished has nothing left to join, and reporting an error here makes startCommand turn a successful command into a failed start", pid, err)
	}
}

// TestJobTerminateReportsDocumentedExitCode pins the status the job-object kill leaves
// behind. docs/known-limitations.md promises 1 for a command the session tore down, and
// that promise is the whole reason jobTerminateExitCode was chosen to match Go's
// os.Process.Kill - but a case that goes through killProcessTree cannot show it: the
// fallback cmd.Process.Kill() ends the process with 1 by itself, so the assertion would
// stay green whatever the constant says. This case therefore takes the command's job out
// of the map and terminates it on its own, which is exactly what session teardown does to
// a scope whose command already returned (commandScopes.releaseAll), and reads the status
// the caller's Wait reports.
//
// The value is compared against the literal 1 rather than against jobTerminateExitCode on
// purpose: reading the constant here would make the case a restatement of the code.
func TestJobTerminateReportsDocumentedExitCode(t *testing.T) {
	cmd := freshExecCmd(runningChildCommand())
	if err := startCommand(cmd); err != nil {
		t.Fatalf("start the command through the product path: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() { terminateStrayProcess(pid) })
	if processGone(pid) {
		t.Fatalf("command pid %d is not running before the job terminate: a command that never ran cannot carry a termination status", pid)
	}
	job := takeCommandJob(cmd)
	if job == nil {
		t.Fatal("startCommand registered no job for the running command: with no job there is nothing here to pin the termination status of")
	}
	job.terminateAndClose()
	err := cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("cmd.Wait after the job terminate = %v (ProcessState nil: %v): want *exec.ExitError - the case owns the only Wait for this command, so a missing status means the job terminate did not end it the way killProcessTree does", pid, cmd.ProcessState == nil)
	}
	if !exitErr.Exited() {
		t.Fatalf("command pid %d after the job terminate = %q, want a terminated process status (err %v)", pid, exitErr.ProcessState, exitErr)
	}
	if got := exitCode(exitErr); got != 1 {
		t.Fatalf("exit code after TerminateJobObject = %d, want the documented 1: a different value changes what runFresh and the audit report for a command the session tore down (docs/known-limitations.md)", got)
	}
	if !processGone(pid) {
		t.Fatalf("command pid %d still alive after its job was terminated", pid)
	}
}

// TestKillProcessTreeReapsOneCommandTreeOnly kills one command of a session that
// is running two, and asserts the victim's whole tree is gone while the sibling
// command and the host process are untouched.
func TestKillProcessTreeReapsOneCommandTreeOnly(t *testing.T) {
	svc := &sshService{ctx: context.Background(), procs: make(map[*exec.Cmd]struct{})}
	dir := t.TempDir()
	victimMarker := filepath.Join(dir, "victim.pid")

	trackedBefore := trackedProcs(svc)
	victimDone := startFreshAsync(t, svc, twoLevelPowerShellCommand(victimMarker))
	victim := waitNewTrackedProc(t, svc, trackedBefore)
	victimPID := victim.Process.Pid
	grandPID := waitMarkerPID(t, victimMarker)

	trackedBefore = trackedProcs(svc)
	siblingDone := startFreshAsync(t, svc, oneLevelPowerShellCommand())
	sibling := waitNewTrackedProc(t, svc, trackedBefore)
	siblingPID := sibling.Process.Pid

	t.Cleanup(func() {
		// Only relevant when the case failed before the kill cleaned anything
		// up: strays would otherwise sit out the rest of their sleep on the
		// runner.
		terminateStrayProcess(victimPID)
		terminateStrayProcess(grandPID)
		terminateStrayProcess(siblingPID)
	})

	if processGone(victimPID) || processGone(grandPID) || processGone(siblingPID) {
		t.Fatalf("probe processes are not all running before the kill (command %d, grandchild %d, sibling %d): the isolation claim would prove nothing",
			victimPID, grandPID, siblingPID)
	}

	killProcessTree(victim)
	waitProcessGone(t, victimPID)
	waitProcessGone(t, grandPID)

	// The sibling must survive its own grace window. A kill that reached the
	// host's whole job would have ended it already.
	time.Sleep(siblingGrace)
	if processGone(siblingPID) {
		t.Fatalf("killing one command also ended the sibling command %d: the reclamation scope is wider than the command it was asked to kill", siblingPID)
	}
	// The item's "the host itself is unaffected" check. A terminated host could
	// not report anything at all, so the sibling assertion above carries the
	// real weight; this one only pins the shape.
	if processGone(os.Getpid()) {
		t.Fatalf("the host process %d reports gone after killing one command tree", os.Getpid())
	}

	killProcessTree(sibling)
	waitProcessGone(t, siblingPID)
	waitFreshReturns(t, victimDone, "victim")
	waitFreshReturns(t, siblingDone, "sibling")
}

// startFreshAsync runs one fresh command through the product handler in the
// background and returns the channel that closes when the handler returns. The
// handler owns the single exec.Cmd.Wait for the command, so the test must never
// wait for the process itself.
func startFreshAsync(t *testing.T, svc *sshService, command string) chan struct{} {
	t.Helper()
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.runFresh(shellRequest{ID: 1, Cmd: command, Fresh: true}, enc, make(chan struct{}))
	}()
	return done
}

// trackedProcs snapshots the processes a service currently tracks.
func trackedProcs(svc *sshService) map[int]*exec.Cmd {
	svc.procMu.Lock()
	defer svc.procMu.Unlock()
	out := make(map[int]*exec.Cmd, len(svc.procs))
	for cmd := range svc.procs {
		if cmd.Process != nil {
			out[cmd.Process.Pid] = cmd
		}
	}
	return out
}

// waitNewTrackedProc returns the command the service started tracking after
// before was taken (the one this caller just launched), or fails.
func waitNewTrackedProc(t *testing.T, svc *sshService, before map[int]*exec.Cmd) *exec.Cmd {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		for pid, cmd := range trackedProcs(svc) {
			if _, known := before[pid]; !known {
				return cmd
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("runFresh never tracked a new process within 15s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitFreshReturns waits for an abandoned handler to finish after its command
// was killed, so the goroutine does not outlive the case.
func waitFreshReturns(t *testing.T, done chan struct{}, label string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(killWaitBudget):
		t.Fatalf("the %s command's handler did not return within %s after the kill", label, killWaitBudget)
	}
}
