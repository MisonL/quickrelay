package host

// Item 225 entry 3 pins that a host which is force-killed or crashes does not
// leave its command processes behind.
//
// The fact under test is what happens to a child after its parent dies, so it
// cannot be observed from inside one process: the probe runs in a child test
// process that starts a command through the product's own path, reports the
// process ids it created, and then exits without any teardown (os.Exit skips
// deferred cleanup, which is the shape of SIGKILL, a crash or a power loss -
// the host never gets the chance to kill anything itself). What the kernel
// does next is the contract:
//
//   - Linux: the command carries Pdeathsig = SIGKILL, so the kernel signals it
//     when the creating thread dies.
//   - Windows: every command runs inside a job object created with
//     JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, and the host puts itself into a
//     host-wide job with the same limit, so the OS closing the handle table at
//     process death terminates the whole tree.
//   - macOS: neither mechanism exists (no PR_SET_PDEATHSIG, no job objects),
//     which is why the case skips there and why docs/known-limitations.md
//     keeps macOS as an open boundary instead of a blanket one.
//
// Taking either mechanism out (the Pdeathsig field on Linux, the
// KILL_ON_JOB_CLOSE limit flag on Windows) makes these subtests fail: that is
// the fault-injection check recorded for this item, run on a CI branch because
// neither platform is available on the macOS development machine.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
)

// qrHostExitProbeEnv selects the probe mode of a child test process. It is
// empty in the parent.
const qrHostExitProbeEnv = "QUICKRELAY_TEST_HOST_EXIT_PROBE"

// qrHostExitProbeDirEnv names the directory the probe writes its marker files
// into. The parent passes its own t.TempDir so the markers are removed with the
// test even when the probe exits by os.Exit (which skips deferred cleanups).
const qrHostExitProbeDirEnv = "QUICKRELAY_TEST_HOST_EXIT_PROBE_DIR"

// probeLifetimeSeconds is how long the probe command runs on its own. It has
// to stay well clear of reclamationWindow: in the failing case the command is
// still alive when the window closes, and the shorter its own lifetime, the
// smaller the residue a red run leaves behind. 60 s is the lifetime
// runningChildCommand already uses in this package.
const probeLifetimeSeconds = 60

// markerTimeout bounds how long the probe waits for its command to report that
// it is running. A shell that cannot get this far within the budget is a broken
// probe, not a reclamation failure, so it fails loudly instead of leaving the
// assertion to pass on a command that had already died by itself.
const markerTimeout = 60 * time.Second

// reclamationWindow is how long the parent waits for the kernel to take the
// probe's processes after the probe exited. The kill happens as part of process
// teardown on both platforms, so anything past a second or two is runner
// scheduling; the wide budget keeps a loaded CI runner from reporting a missing
// reclamation that is only slow.
const reclamationWindow = 20 * time.Second

// childTestBudget bounds the probe child process end to end: its own test
// startup, starting the command, the marker wait and the exit. testproc.Run
// kills the child's process tree when the budget fires, so a probe that hangs
// fails this case with output instead of dragging the package into the go test
// global timeout.
const childTestBudget = 150 * time.Second

// TestHostExitReapsCommandProcesses covers the host-killed and host-crashed
// path for both command shapes the host starts: the one-shot fresh command and
// the persistent shell. Both have to be reclaimed by the platform mechanism,
// not only by the session's orderly teardown.
func TestHostExitReapsCommandProcesses(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS has neither PR_SET_PDEATHSIG nor job objects, so a host killed there leaves its shells behind by design; docs/known-limitations.md keeps it as an open boundary (item 225 entry 3)")
	}
	switch mode := os.Getenv(qrHostExitProbeEnv); mode {
	case "fresh":
		probeFreshDiesWithHost(t)
		t.Fatalf("probe child returned instead of exiting: the fresh command was never handed over for reclamation")
	case "persistent":
		probePersistentDiesWithHost(t)
		t.Fatalf("probe child returned instead of exiting: the persistent shell was never handed over for reclamation")
	case "":
		// Not the probe child: run the parent checks below.
	default:
		t.Fatalf("unknown %s mode %q", qrHostExitProbeEnv, mode)
	}

	for _, mode := range []string{"fresh", "persistent"} {
		t.Run(mode, func(t *testing.T) {
			out := runHostExitProbe(t, mode, t.TempDir())
			pids := probeReportedPIDs(t, out)
			t.Cleanup(func() {
				for _, pid := range pids {
					terminateStrayProcess(pid)
				}
			})
			// The probe checked liveness in its own process right before
			// exiting and exits non-zero when a pid was already gone, so a
			// command that died on its own fails runHostExitProbe above rather
			// than passing this loop for the wrong reason.
			for _, pid := range pids {
				waitProcessGone(t, pid)
			}
		})
	}
}

// runHostExitProbe runs the probe child for one mode and returns its output.
func runHostExitProbe(t *testing.T, mode, scratchDir string) string {
	t.Helper()
	res := testproc.Run(t, testproc.Options{
		Budget: childTestBudget,
		Env: append(os.Environ(),
			qrHostExitProbeEnv+"="+mode,
			qrHostExitProbeDirEnv+"="+scratchDir),
	}, os.Args[0], "-test.run=^TestHostExitReapsCommandProcesses$", "-test.count=1", "-test.v")
	out := string(res.Combined())
	if res.Err != nil {
		t.Fatalf("probe child for mode %q did not exit cleanly (%v):\n%s", mode, res.Err, truncForLog(out))
	}
	return out
}

// probeReportedPIDs reads the process ids the probe published and fails when it
// published the wrong number of them.
func probeReportedPIDs(t *testing.T, out string) []int {
	t.Helper()
	var pids []int
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(line, "PROBE_PID ")
		if !ok {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil || pid <= 0 {
			t.Fatalf("probe published an unusable pid line %q:\n%s", line, truncForLog(out))
		}
		pids = append(pids, pid)
	}
	if len(pids) == 0 {
		t.Fatalf("probe published no PROBE_PID line, so nothing was asserted about reclamation:\n%s", truncForLog(out))
	}
	if len(pids) != probeExpectedPIDs() {
		t.Fatalf("probe published %d pids, want the %d this platform's shape starts:\n%s",
			len(pids), probeExpectedPIDs(), truncForLog(out))
	}
	return pids
}

// waitProcessGone asserts the kernel reclaimed the pid after the process that
// started it died.
func waitProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(reclamationWindow)
	for {
		if processGone(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("process %d outlived the process that started it by more than %s: the platform's parent-death reclamation is missing, so a killed or crashed host leaves this running past the session TTL",
				pid, reclamationWindow)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// probeFreshDiesWithHost is the child-process half of the fresh case: start a
// one-shot command through the product's own handler, publish its process ids,
// exit without teardown.
func probeFreshDiesWithHost(t *testing.T) {
	shape := probeFreshShape()
	svc := &sshService{ctx: context.Background(), uuid: "probe", procs: make(map[*exec.Cmd]struct{})}
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	readDone := make(chan struct{})
	go svc.runFresh(shellRequest{ID: 1, Cmd: shape.command, Fresh: true}, enc, readDone)
	pid := waitTracked(t, svc)
	reportProbeProcesses(t, shape, pid)
}

// probePersistentDiesWithHost is the child-process half of the persistent case:
// the long-lived shell that the R3 machine check saw surviving a killed host.
func probePersistentDiesWithHost(t *testing.T) {
	shape := probePersistentShape()
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("start persistent shell in the probe: %v", err)
	}
	svc := &sshService{ctx: context.Background(), uuid: "probe", procs: make(map[*exec.Cmd]struct{})}
	svc.trackActive(sh.cmd)
	sh.stdoutLines = startLinePump(sh.stdout)
	sh.stderrLines = startLinePump(sh.stderr)
	var out bytes.Buffer
	enc := &jsonLineWriter{w: &out}
	go svc.runPersistent(shellRequest{ID: 1, Cmd: shape.command}, sh, enc, make(chan struct{}))
	reportProbeProcesses(t, shape, sh.cmd.Process.Pid)
}

// reportProbeProcesses waits until the command proved it is running, publishes
// every process id reclamation has to reach, and ends the process. The liveness
// check belongs here, before the exit: a probe whose command was already gone
// would make the parent's "gone now" loop pass for a reason that has nothing to
// do with reclamation.
func reportProbeProcesses(t *testing.T, shape probeShape, directPID int) {
	descendant := waitMarkerPID(t, shape.markerFile)
	pids := []int{directPID}
	if shape.markerIsDescendantPID {
		pids = append(pids, descendant)
	}
	for _, pid := range pids {
		if processGone(pid) {
			t.Fatalf("probe command %d was already gone before the probe exited: the run would assert reclamation over a process that died on its own", pid)
		}
	}
	for _, pid := range pids {
		fmt.Printf("PROBE_PID %d\n", pid)
	}
	_ = os.Stdout.Sync()
	// No teardown of any kind: os.Exit is the crash shape. Only the marker file
	// is removed, because leaving it behind would make a later run of the same
	// probe read a stale pid.
	_ = os.Remove(shape.markerFile)
	os.Exit(0)
}

// waitMarkerPID waits for the command to write its marker file and returns the
// pid it carries. A command that never gets that far is a broken probe rather
// than a reclamation failure, so it fails the case with the last read error.
func waitMarkerPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(markerTimeout)
	var lastErr error
	for {
		if raw, err := os.ReadFile(path); err == nil {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if convErr == nil && pid > 0 {
				return pid
			}
			lastErr = fmt.Errorf("marker %q holds %q: %w", path, strings.TrimSpace(string(raw)), convErr)
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe command never wrote its marker %s within %s (last error: %v)", path, markerTimeout, lastErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// probeShape is one platform's shape for the probes: the command text that
// starts the process tree and writes its readiness marker, the marker path, and
// whether the marker carries a descendant pid (so the assertion has to reach
// into a second level) or the command's own pid.
type probeShape struct {
	command               string
	markerFile            string
	markerIsDescendantPID bool
}

// probeMarkerPath names one marker file for the probe run. The directory comes
// from the parent (its t.TempDir, so a red run leaves nothing behind); the
// probe removes the file itself before it exits, because os.Exit skips the
// deferred cleanup the parent registered.
func probeMarkerPath(name string) string {
	dir := os.Getenv(qrHostExitProbeDirEnv)
	if dir == "" {
		fmt.Printf("PROBE_NO_SCRATCH_DIR %s is unset\n", qrHostExitProbeDirEnv)
		os.Exit(1)
	}
	return filepath.Join(dir, name)
}
