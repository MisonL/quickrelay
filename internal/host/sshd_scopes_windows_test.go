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

// startFinishedCommand runs one fresh command through the product's own start and
// bookkeeping path (startCommand, so it gets its job; trackActive and clearActive,
// so the job is handed to the session's scopes exactly as a returning handler does)
// and returns the status its Wait saw plus the pid it left behind.
func startFinishedCommand(t *testing.T, svc *sshService, scratch, name string, wantExit int) (int, int) {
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
	svc.clearActive(cmd)
	return code, leftPID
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
	codeA, leftA := startFinishedCommand(t, svc, scratch, "session-a", 0)
	if codeA != 0 {
		t.Fatalf("the detached command exited %d, want 0 so the leftover is the only thing left to reclaim", codeA)
	}
	codeOther, leftOther := startFinishedCommand(t, other, scratch, "session-b", 0)
	if codeOther != 0 {
		t.Fatalf("the other session's command exited %d, want 0", codeOther)
	}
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
