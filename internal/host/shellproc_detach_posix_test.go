//go:build !windows

package host

// Item 225 task C, the POSIX leak that docs/known-limitations.md registers but
// nothing pinned: killProcessTree names one process group, so a descendant that
// left that group is outside every session teardown, and a command that finished
// on its own is outside it entirely (clearActive already dropped it and POSIX has
// no scope handle to hand over). Both cases below pin the residue as it is today;
// posixReclaimsDetachedDescendants is the seam that turns them into regressions
// the moment a fix lands. Nothing here changes host behaviour.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// detachProbeEnv re-enters this test binary as the parent of the escaping
// descendant. macOS ships no `setsid` utility and refuses `set -m` in a
// non-interactive shell, so the group escape has to come from a program that can
// call setsid(2) itself; a child test process is the shape this package already
// uses for host-side probes (see shellproc_orphan_test.go).
const detachProbeEnv = "QUICKRELAY_TEST_DETACH_DESCENDANT_PROBE"

// detachProbeMarkerEnv names the file the probe writes its descendant's pid into.
const detachProbeMarkerEnv = "QUICKRELAY_TEST_DETACH_DESCENDANT_MARKER"

// posixReclaimsDetachedDescendants records whether the product reclaims what
// session teardown cannot reach today. It is false: killProcessTree signals
// -pgid only, and commandScopes is empty on POSIX. A fix (cgroup, subreaper,
// recorded group, or a tree walk) flips it to true, and these cases then assert
// reclamation instead of the gap - leaving it false after such a change turns
// them red, which is the alert. Both halves were measured with throwaway edits to
// product files (reverted, not committed): extending killProcessTree to walk the
// descendant tree and signal each descendant's own group turns the first case red
// and leaves the second green, while giving POSIX commandScopes the Windows
// detach/releaseAll semantics (record the group at clearActive, signal it at
// teardown) does the opposite - each closes exactly one of the two layers, which is
// the point.
const posixReclaimsDetachedDescendants = false

// detachedLeakWindow is how long the escaping descendant is watched after
// teardown. SIGKILL cannot be blocked or queued, so a kill that reached the pid
// would show on the first poll; the window is scheduling headroom on a loaded
// runner, and the descendant's own lifetime (probeLifetimeSeconds) is far longer.
const detachedLeakWindow = 3 * time.Second

// TestSessionTeardownLeaksDescendantThatLeftTheGroup pins that the group signal
// stops at the group boundary: inside one tracked command, the descendant that
// stayed in the group is reclaimed and the one that called setsid is not.
func TestSessionTeardownLeaksDescendantThatLeftTheGroup(t *testing.T) {
	if os.Getenv(detachProbeEnv) == "1" {
		runDetachedDescendantProbe()
		t.Fatalf("detach probe returned instead of waiting for its detached child")
	}

	scratch := t.TempDir()
	detachedMarker := filepath.Join(scratch, "detached.pid")
	sameGroupMarker := filepath.Join(scratch, "same-group.pid")
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}

	cmd := freshExecCmd(detachedDescendantScript(detachedMarker, sameGroupMarker))
	if err := startCommand(cmd); err != nil {
		t.Fatalf("start the two-descendant command: %v", err)
	}
	svc.trackActive(cmd)
	// Every pid the command created has to be reachable from here on, including
	// when an assertion below fails before teardown: killTestProcessGroup takes
	// the command's own group and terminateStrayProcess takes the escaped one,
	// both guarded by processGone so a recycled pid is never touched.
	shellPID := cmd.Process.Pid
	var stray []int
	t.Cleanup(func() {
		_ = killTestProcessGroup(shellPID)
		for _, pid := range stray {
			terminateStrayProcess(pid)
		}
	})

	detachedPID := waitMarkerPID(t, detachedMarker)
	sameGroupPID := waitMarkerPID(t, sameGroupMarker)
	stray = append(stray, detachedPID, sameGroupPID)

	// The escape is asserted, never assumed: if the probe's child were still in
	// the command's group, the survival checked below would only prove that the
	// group kill was skipped.
	groupPID := commandGroup(t, shellPID)
	detachedGroup := commandGroup(t, detachedPID)
	if detachedGroup == groupPID {
		t.Fatalf("the probe descendant %d is still in the command's process group %d: the escape did not happen, so this case would assert nothing", detachedPID, groupPID)
	}
	// Leading its own group is the second half of the criterion: an escape that
	// merely landed in some third group would be a different bug, and the ps STAT
	// column logs the session-leader flag beside it as human-readable evidence.
	if detachedGroup != detachedPID {
		t.Fatalf("the probe descendant %d sits in group %d instead of leading its own: the probe did not create a session of its own", detachedPID, detachedGroup)
	}
	if commandGroup(t, sameGroupPID) != groupPID {
		t.Fatalf("the control descendant %d left the command's process group (%d, want %d): the control has to sit inside the kill's target",
			sameGroupPID, commandGroup(t, sameGroupPID), groupPID)
	}
	for _, pid := range []int{shellPID, sameGroupPID, detachedPID} {
		if processGone(pid) {
			t.Fatalf("pid %d was already gone before teardown: a probe that died on its own makes a missing kill look like reclamation", pid)
		}
	}
	logProcessTable(t, "before session teardown", shellPID, sameGroupPID, detachedPID)

	svc.killActive()
	// The handler's Wait comes first, the way runFresh does it: the command is a
	// child of this test process, so unreaped it would still answer signal 0.
	if err := cmd.Wait(); err == nil {
		t.Fatal("the killed command's Wait reported success: teardown must leave a status for the handler, not a clean exit")
	}
	logProcessTable(t, "after session teardown", shellPID, sameGroupPID, detachedPID)

	waitGoneAtTeardown(t, sameGroupPID, "the descendant that stayed in the command's process group")
	assertDescendantState(t, detachedPID, "the descendant that left the process group")
}

// TestSessionTeardownLeaksLeftoverOfFinishedCommand pins the second POSIX layer:
// a command that ended before teardown is no longer in s.procs, so the group its
// background job still belongs to is never named at all. The tracked control in
// the same service is what shows killActive did run.
func TestSessionTeardownLeaksLeftoverOfFinishedCommand(t *testing.T) {
	scratch := t.TempDir()
	leftoverMarker := filepath.Join(scratch, "leftover.pid")
	svc := &sshService{procs: make(map[*exec.Cmd]struct{})}

	// The way runFresh ends: the command's own Wait, then the deferred
	// clearActive, then (later, on a different request) the session teardown.
	cmd := freshExecCmd("sleep " + strconv.Itoa(probeLifetimeSeconds) +
		" & echo $! > " + shellSingleQuote(leftoverMarker) + "; exit 0")
	if err := startCommand(cmd); err != nil {
		t.Fatalf("start the finishing command: %v", err)
	}
	svc.trackActive(cmd)
	shellPID := cmd.Process.Pid
	var leftoverPID int
	t.Cleanup(func() {
		_ = killTestProcessGroup(shellPID)
		if leftoverPID != 0 {
			terminateStrayProcess(leftoverPID)
		}
	})
	leftoverPID = waitMarkerPID(t, leftoverMarker)
	// The leftover is compared against the command's own pid rather than against
	// getpgid(shellPID): shellProcAttr sets Setpgid, so the shell leads the group it
	// was born in, and by the time its marker is readable the shell may already have
	// exited - which is the shape this case is about.
	if pgid := commandGroup(t, leftoverPID); pgid != shellPID {
		t.Fatalf("the leftover %d runs in process group %d, not the command's own %d: the case would be measuring the escape pinned by TestSessionTeardownLeaksDescendantThatLeftTheGroup instead",
			leftoverPID, pgid, shellPID)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the command was meant to finish on its own with status 0: %v", err)
	}
	svc.clearActive(cmd)

	control := startRunningChild(t)
	controlPID := control.Process.Pid
	svc.trackActive(control)
	t.Cleanup(func() { terminateStrayProcess(controlPID) })

	if processGone(leftoverPID) || processGone(controlPID) {
		t.Fatalf("a probe was already gone before teardown (finished command's leftover %d gone=%v, running control %d gone=%v)",
			leftoverPID, processGone(leftoverPID), controlPID, processGone(controlPID))
	}

	svc.killActive()
	if err := control.Wait(); err == nil {
		t.Fatal("the running control's Wait reported success: teardown must end it with a status")
	}
	waitGoneAtTeardown(t, controlPID, "the tracked control command")
	assertDescendantState(t, leftoverPID, "the leftover of a command that finished before teardown")
}

// assertDescendantState is the seam both cases end on. With the product as it is
// today it requires the process to stay alive for detachedLeakWindow: a single
// liveness check right after the kill would also pass on a process that was
// SIGKILLed but not reaped yet, since an unreaped process still answers signal 0.
// Flipping posixReclaimsDetachedDescendants turns the same helper into the
// reclamation assertion.
func assertDescendantState(t *testing.T, pid int, what string) {
	t.Helper()
	if posixReclaimsDetachedDescendants {
		waitGoneAtTeardown(t, pid, what)
		return
	}
	deadline := time.Now().Add(detachedLeakWindow)
	for {
		if processGone(pid) {
			t.Fatalf("%s %d stopped naming a process during session teardown: session teardown can now reclaim what its process-group signal does not name, so flip posixReclaimsDetachedDescendants to true in internal/host/shellproc_detach_posix_test.go and move the boundary in docs/known-limitations.md to reclaimed behaviour",
				what, pid)
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// detachedDescendantScript is the command text: two descendants of one tracked
// command, one that stays in its process group and one whose own child leaves it.
// Both descendants are forked without redirection, so they inherit the command's
// output pipes the way an unredirected background job does.
func detachedDescendantScript(detachedMarker, sameGroupMarker string) string {
	exe, err := filepath.Abs(os.Args[0])
	if err != nil {
		exe = os.Args[0]
	}
	probe := detachProbeEnv + "=1 " + detachProbeMarkerEnv + "=" + shellSingleQuote(detachedMarker) +
		" " + shellSingleQuote(exe) +
		" -test.run=TestSessionTeardownLeaksDescendantThatLeftTheGroup -test.count=1 &"
	control := "sleep " + strconv.Itoa(probeLifetimeSeconds) + " & echo $! > " + shellSingleQuote(sameGroupMarker)
	return probe + "\n" + control + "\nwait\n"
}

// runDetachedDescendantProbe is the child half: start a sleep that belongs to no
// process group the command teardown can name, publish its pid, and stay alive
// until the group kill takes this probe down.
func runDetachedDescendantProbe() {
	marker := os.Getenv(detachProbeMarkerEnv)
	if marker == "" {
		fmt.Printf("PROBE_NO_MARKER %s is unset\n", detachProbeMarkerEnv)
		os.Exit(1)
	}
	child := exec.Command("sleep", strconv.Itoa(probeLifetimeSeconds))
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		fmt.Printf("PROBE_START_FAILED %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(marker, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		fmt.Printf("PROBE_MARKER_FAILED %v\n", err)
		_ = child.Process.Kill()
		os.Exit(1)
	}
	if err := child.Wait(); err != nil {
		fmt.Printf("PROBE_CHILD_ENDED %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// commandGroup is the process group a pid belongs to, the same quantity
// killProcessTree targets.
func commandGroup(t *testing.T, pid int) int {
	t.Helper()
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		t.Fatalf("getpgid(%d): %v", pid, err)
	}
	return pgid
}

// logProcessTable records the pid/group relationship the assertion turns on. The
// column set is the one both macOS and Linux ps accept; the session id is not
// asserted here because the probe sets it by construction (Setsid) and ps spells
// that column differently on the two platforms.
func logProcessTable(t *testing.T, when string, pids ...int) {
	t.Helper()
	args := []string{"-o", "pid,ppid,pgid,stat,command"}
	for _, pid := range pids {
		args = append(args, "-p", strconv.Itoa(pid))
	}
	out, err := exec.Command("ps", args...).CombinedOutput()
	if err != nil {
		t.Logf("%s: ps failed: %v (%s)", when, err, truncForLog(string(out)))
		return
	}
	t.Logf("%s:\n%s", when, out)
}
