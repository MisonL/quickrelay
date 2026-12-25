//go:build windows

package host

// Item 225 entry 3, the scopes layer. sshService.scopes keeps the job handle of
// every command that finished on its own while the session was still live, and
// killActive terminates them at teardown. Before this case, nothing asserted that
// layer directly: TestHostExitReapsCommandProcesses covers the host dying, and
// TestKillProcessTreeReapsOneCommandTreeOnly covers the mid-session kill of a
// command that is still tracked. The gap in between - a --fresh command that ran
// to completion, left a process behind, and whose job therefore no longer belongs
// to any tracked command - is the one commandScopes exists for, and it was only
// ever argued about in the docs.
//
// Three claims, each with a way to be wrong that the others would not catch:
//
//   - the leftover is gone after teardown, which only scopes.releaseAll can do
//     (the command itself already exited, so nothing tracked points at its job);
//   - a second session's leftover is untouched, which fails if the scope set ever
//     stops being per-session;
//   - a command that finished but had not been cleared yet keeps its real exit
//     code through teardown, which fails if the extra terminate degrades a status
//     the handler had not read yet (the item 209 invariant, now seen through the
//     job path rather than the bare cmd.Start path the old case used).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// scopesLeftoverBound is how long a job-terminated process may take to stop
// naming a pid. TerminateJobObject is synchronous, so this is scheduling
// headroom on a loaded runner rather than an expected delay; it stays well inside
// the leftover's own lifetime (probeLifetimeSeconds), so a passing run cannot be
// the probe giving up.
const scopesLeftoverBound = 20 * time.Second

// scopesDetachedCommand is a command that outlives itself: it starts a second
// PowerShell that sleeps for the probe lifetime, publishes that child's pid, and
// exits with the given code. The published pid is what the assertions are about -
// it is a member of this command's job only through the job the command joined at
// startup, and it belongs to no tracked command once this one returns.
func scopesDetachedCommand(markerFile string, wantExit int) string {
	sleep := "Start-Sleep -Seconds " + strconv.Itoa(probeLifetimeSeconds)
	return "$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','" + sleep + "' -PassThru;" +
		" Set-Content -LiteralPath " + psSingleQuote(markerFile) + " -Value $p.Id;" +
		" exit " + strconv.Itoa(wantExit)
}

// startLeftoverCommand runs one fresh command through the product's own start path
// (startCommand, so it gets a job) and tracking (trackActive), waits for it to
// finish on its own, and returns the command, the status its Wait saw and the pid it
// left behind.
//
// It deliberately does not call clearActive: the cases below need to choose when the
// handover happens relative to teardown, which is the ordering the review flagged.
func startLeftoverCommand(t *testing.T, svc *sshService, scratch, name string, wantExit int) (*exec.Cmd, int, int) {
	t.Helper()
	marker := filepath.Join(scratch, name+".pid")
	cmd := freshExecCmd(scopesDetachedCommand(marker, wantExit))
	if err := startCommand(cmd); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	svc.trackActive(cmd)
	leftPID := waitMarkerPID(t, marker)
	t.Cleanup(func() { terminateStrayProcess(leftPID) })
	// The command returns on its own; the leftover does not.
	code := exitCode(cmd.Wait())
	return cmd, code, leftPID
}

// scopesAreEmpty reports whether the session kept any job. Teardown must leave none
// behind, which is the postcondition the drain loop in commandScopes.releaseAll
// promises.
func scopesAreEmpty(svc *sshService) bool {
	svc.scopes.mu.Lock()
	defer svc.scopes.mu.Unlock()
	return len(svc.scopes.jobs) == 0
}

// TestScopeHandedOverAroundTeardown covers the two orderings a returning handler can
// have with session teardown, and pins that either way the leftover is reclaimed and
// no job is left in the session's scopes.
//
// The interesting one is the sub-case "untracked-before-teardown", which is the
// interleaving the review flagged: the command's handler has already dropped it from
// s.procs, teardown then runs (its snapshot no longer contains the command, and the
// scope drain finds nothing to drain), and only afterwards does the handler hand the
// job over. That sequence is reachable with clearActive exactly as it is written now - it
// deletes under procMu, unlocks, and only then detaches - and before the fix it lost the
// job in a list nobody drains again, so the leftover outlived the session and had to wait
// for the host to exit.
//
// The test reproduces that sequence by calling the two halves directly, with teardown
// between them: the product has no seam to pause between those two statements, so driving
// them by hand is the only way to obtain this interleaving (that missing seam, and why none
// was added, is recorded in commit cd499dd).
//
// Nothing here claims the lock was widened to cover the handover - procMu is not part of the
// argument. The closure is inside commandScopes: releaseAll sets dead and takes the list
// under scopes.mu, detach reads dead under the same mutex, so a handover either lands before
// the drain (the drain takes it) or after it (the handover releases it on the spot).
//
// Which claim is measured, and which is not: dropping the dead checks turns this sub-case
// red (that is what the R1 revert injection exercised). The re-check at the end of
// releaseAll has no red case of its own; it is what makes "the list is empty when teardown
// returns" a property of the code rather than a consequence of reading the flag correctly.
// So read this case as evidence about dead, and not as evidence that procMu covers the
// handover - a maintainer who reads it the other way will call those two pieces redundant
// and delete them, and the lost job comes back.
func TestScopeHandedOverAroundTeardown(t *testing.T) {
	t.Run("untracked-before-teardown", func(t *testing.T) {
		scratch := t.TempDir()
		svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
		cmd, _, leftPID := startLeftoverCommand(t, svc, scratch, "handover", 0)

		svc.procMu.Lock()
		delete(svc.procs, cmd)
		svc.procMu.Unlock()

		svc.killActive()
		svc.scopes.detach(cmd)

		if !scopesAreEmpty(svc) {
			t.Fatal("a scope handed over after teardown was kept in a list nobody drains: the session ended with a job still open, so the process inside it runs past the session")
		}
		waitGoneAtTeardown(t, leftPID, "the leftover of a scope handed over after teardown")
	})

	t.Run("clear-after-teardown", func(t *testing.T) {
		scratch := t.TempDir()
		svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
		cmd, _, leftPID := startLeftoverCommand(t, svc, scratch, "late-clear", 0)

		// The real deferred call, arriving after the session was already torn down.
		// Here teardown still has the command in its snapshot, so the job is taken by
		// that path; the case holds because it must not also be double-released by the
		// late handover, and the leftover must still be gone.
		svc.killActive()
		svc.clearActive(cmd)

		if !scopesAreEmpty(svc) {
			t.Fatal("clearActive after teardown left a job in the session's scopes")
		}
		waitGoneAtTeardown(t, leftPID, "the leftover of a command cleared after teardown")
	})
}

// waitGoneAtTeardown asserts a process the session left behind is ended by
// teardown, with the message naming the layer under test.
func waitGoneAtTeardown(t *testing.T, pid int, what string) {
	t.Helper()
	deadline := time.Now().Add(scopesLeftoverBound)
	for {
		if processGone(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is still running %s after killActive: the session's scopes never released it, so a --fresh command that finished on its own leaves a process running past the session it belonged to",
				what, scopesLeftoverBound)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestSessionTeardownReapsDetachedCommandTree(t *testing.T) {
	scratch := t.TempDir()
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}
	other := &sshService{procs: make(map[*exec.Cmd]struct{})}
	t.Cleanup(func() { other.killActive() })

	// A finished command of this session, and the same shape in another session.
	cmdA, codeA, leftA := startLeftoverCommand(t, svc, scratch, "session-a", 0)
	if codeA != 0 {
		t.Fatalf("the detached command exited %d, want 0 so the leftover is the only thing left to reclaim", codeA)
	}
	cmdOther, codeOther, leftOther := startLeftoverCommand(t, other, scratch, "session-b", 0)
	if codeOther != 0 {
		t.Fatalf("the other session's command exited %d, want 0", codeOther)
	}
	// Both handlers return normally, handing their jobs to their own sessions.
	svc.clearActive(cmdA)
	other.clearActive(cmdOther)
	if processGone(leftA) || processGone(leftOther) {
		t.Fatalf("the leftovers are not running before teardown (a=%d gone=%v, b=%d gone=%v): the probe did not outlive its command, so nothing here would prove reclamation",
			leftA, processGone(leftA), leftOther, processGone(leftOther))
	}

	// A command that finished but has not been cleared yet: its handler is still
	// going to Wait, and teardown runs first. 42 is the value that must survive.
	cmdC := startExit42ChildManaged(t)
	svc.trackActive(cmdC)
	svc.killActive()
	errC := cmdC.Wait()
	if got := exitCode(errC); got != 42 {
		t.Fatalf("a command that finished before teardown reports exit %d (err %v): teardown changed a status the handler had not read yet, so the agent gets 1 for a command that really exited 42", got, errC)
	}

	// The leftovers of this session are gone; the other session's is not.
	if !scopesAreEmpty(svc) {
		t.Fatal("killActive returned with jobs still kept in this session's scopes: the drain stopped before the list was empty")
	}
	waitGoneAtTeardown(t, leftA, "this session's detached leftover")
	time.Sleep(siblingGrace)
	if processGone(leftOther) {
		t.Fatalf("tearing one session down ended another session's leftover %d: the reclamation scope is wider than the session it was called on", leftOther)
	}
	// The host itself survived, which is what lets the assertions above run at all:
	// a releaseAll that reached the host-wide job would have taken the test process
	// down with the leftovers.
	if self := os.Getpid(); processGone(self) {
		t.Fatalf("the test process %d reports gone after teardown", self)
	}
}
