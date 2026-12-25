//go:build !windows

package host

// Item 225 entry 3, the teardown layer, POSIX side.
//
// sshService.scopes is deliberately an empty struct here (shellproc_job_posix.go):
// POSIX has no job object, so a command that finished on its own and left a
// descendant behind has nothing to hand to the session, and that leftover is the
// boundary docs/known-limitations.md records rather than something to assert as
// reclaimed. What POSIX teardown does guarantee is the other half of the same
// promise, and nothing covered it for a two-level tree:
//
//   - a command still running when the session ends is killed together with
//     everything in its process group, including a grandchild it forked;
//   - that group kill stays inside the session that called it, so another session's
//     command and its group are untouched;
//   - a command that had already finished but not yet been cleared keeps the exit
//     code its handler is about to read.
//
// The third claim also pins the inertness of the scope layer: killActive gains a
// releaseAll step for every session, and on POSIX it must change nothing about the
// records of commands that finished on their own.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// scopesOtherSessionGrace is how long another session's command is watched after
// this one is torn down: the group signal arrives at once, so a short window tells
// "scoped to one session" from "took the host".
const scopesOtherSessionGrace = 2 * time.Second

// scopesKillBound bounds the wait for a group-killed process to stop naming a pid.
// SIGKILL is not blockable, so this is scheduling headroom on a loaded runner, and
// it stays far inside the probe's own lifetime (probeLifetimeSeconds).
const scopesKillBound = 20 * time.Second

// scopesTwoLevelCommand is a command with a real child rather than an exec'd one:
// it backgrounds a sleep, publishes that child's pid, and then waits, so the shell
// and the sleep are two processes in one process group. killProcessTree's group
// signal is what has to reach both.
func scopesTwoLevelCommand(markerFile string) string {
	sleep := "sleep " + strconv.Itoa(probeLifetimeSeconds)
	return sleep + " & echo $! > " + shellSingleQuote(markerFile) + "; " + sleep
}

// startTwoLevelCommand starts one such command through the product's start and
// bookkeeping path and returns the command plus the two pids it owns.
func startTwoLevelCommand(t *testing.T, svc *sshService, scratch, name string) (*exec.Cmd, int, int) {
	t.Helper()
	marker := filepath.Join(scratch, name+".pid")
	cmd := freshExecCmd(scopesTwoLevelCommand(marker))
	if err := startCommand(cmd); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	svc.trackActive(cmd)
	childPID := cmd.Process.Pid
	grandPID := waitMarkerPID(t, marker)
	t.Cleanup(func() {
		terminateStrayProcess(grandPID)
		terminateStrayProcess(childPID)
	})
	if processGone(childPID) || processGone(grandPID) {
		t.Fatalf("%s did not stay alive before teardown (command %d gone=%v, child %d gone=%v): a probe that was already gone would make any kill look like reclamation",
			name, childPID, processGone(childPID), grandPID, processGone(grandPID))
	}
	return cmd, childPID, grandPID
}

// waitGoneAtTeardown asserts the session's teardown ended this process, naming the
// layer that owes it.
func waitGoneAtTeardown(t *testing.T, pid int, what string) {
	t.Helper()
	deadline := time.Now().Add(scopesKillBound)
	for {
		if processGone(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is still running %s after killActive: the session teardown did not reach it, so it outlives the session it was started in",
				what, scopesKillBound)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestSessionTeardownKillsTrackedCommandGroup(t *testing.T) {
	scratch := t.TempDir()
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
	other := &sshService{procs: make(map[*exec.Cmd]struct{})}
	t.Cleanup(func() { other.killActive() })

	cmdA, shellA, grandA := startTwoLevelCommand(t, svc, scratch, "session-a")
	// That session stays alive through this case and is not waited on: its own
	// teardown is the registered cleanup, and waiting would block until then.
	_, shellOther, grandOther := startTwoLevelCommand(t, other, scratch, "session-b")

	// A command that finished on its own but has not been cleared yet: teardown
	// runs before its handler's Wait, and 42 is the value that must survive.
	cmdC := startExit42ChildManaged(t)
	svc.trackActive(cmdC)

	svc.killActive()

	// The handler's Wait comes first, the way it does in runFresh, and the order is
	// load-bearing rather than stylistic: the killed command is a child of this test
	// process, and a process that exited but has not been reaped yet still answers
	// signal 0 as alive, so checking before the reap would fail a working kill. The
	// grandchild needs no reap here - init takes it over once its shell dies.
	if err := cmdA.Wait(); err == nil {
		t.Fatal("the killed command's Wait returned no error: a command ended by teardown must report a status, not success")
	}
	// The whole tree of the killed session, both levels.
	waitGoneAtTeardown(t, shellA, "the session's command process")
	waitGoneAtTeardown(t, grandA, "the grandchild inside that command's process group")
	if err := cmdA.Wait(); err == nil {
		t.Fatal("the killed command's Wait returned no error: a command ended by teardown must report a status, not success")
	}

	// The other session is untouched, both levels.
	time.Sleep(scopesOtherSessionGrace)
	if processGone(shellOther) || processGone(grandOther) {
		t.Fatalf("tearing one session down reached the other session's tree (command %d gone=%v, child %d gone=%v): the kill is wider than the session it was called on",
			shellOther, processGone(shellOther), grandOther, processGone(grandOther))
	}

	// C finished before teardown; its status still reaches its one Wait intact.
	if got := exitCode(cmdC.Wait()); got != 42 {
		t.Fatalf("a command that finished before teardown reports exit %d: teardown changed a status the handler had not read yet, so the agent gets 1 for a command that really exited 42", got)
	}
	// The test process is still here, which is what makes the assertions above
	// mean anything: a kill aimed at the wrong process group would have ended it.
	if processGone(os.Getpid()) {
		t.Fatal("the test process reports gone after teardown")
	}
}
