//go:build !windows

package host

// Item 225 entry 3, the privilege-elevation relaunch. On macOS/Linux a non-root
// host re-executes itself through sudo, so the process the user actually started
// sits two levels above the elevated one:
//
//	outer host -> sudo -> sudo's monitor -> elevated host
//
// Killing the outer host must not leave a root-resident host running with nobody
// left to end it, and that residue is worse than an orphaned shell.
//
// The case reproduces the shape without sudo, because sudo needs a tty, a
// password and a policy the test environment cannot assume: the probe's
// "launcher" starts a "shim" that outlives it and stands in for sudo's monitor,
// the shim starts the "guarded" process, and the launcher then SIGKILLs itself.
// Because the shim stays alive, the guarded process is never reparented and no
// parent-death signal can reach it: watching the launcher pid is the only thing
// that takes it out, which is exactly the residual case LauncherGuard exists for.
//
// The shim reaps the guarded process the way sudo's monitor does, which is what
// makes the parent's check mean anything: a process that exited but was never
// reaped still answers signal 0 as alive, so without the reap an ending guard
// would look like a missing one in both directions.
//
// Against the placeholder in launcher_posix.go this case fails: the guard never
// fires, so the guarded process is still there when the window closes.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
)

const (
	// qrLauncherProbeModeEnv selects the probe role inside a child test process;
	// it is empty in the parent.
	qrLauncherProbeModeEnv = "QUICKRELAY_TEST_LAUNCHER_PROBE"
	// qrLauncherProbeScratchEnv names the parent's t.TempDir so a red run leaves
	// no files behind.
	qrLauncherProbeScratchEnv = "QUICKRELAY_TEST_LAUNCHER_SCRATCH"
	// qrLauncherProbeLauncherEnv carries the pid the guarded process must watch.
	qrLauncherProbeLauncherEnv = "QUICKRELAY_TEST_LAUNCHER_PID"
	// qrGuardedReportPPID asks the elevated probe to record its parent again after
	// a delay, so the case can prove a re-parenting actually happened.
	qrGuardedReportPPID = "QUICKRELAY_TEST_LAUNCHER_REPORT_PPID"

	probeFileShimPID           = "shim.pid"
	probeFileOuterLog          = "outer.log"
	probeFileOuterArmed        = "outer-armed"
	probeFileKillNow           = "kill-now"
	probeFileGuardedPPIDBefore = "guarded.ppid-before"
	probeFileGuardedPPIDAfter  = "guarded.ppid-after"
	probeFileGuardedPID        = "guarded.pid"
	probeFileGuardFired        = "guard-fired"
	probeFileShimLog           = "shim.log"
	probeFileGuardedLog        = "guarded.log"
)

// reparentObserveDelay is how long the elevated probe waits before recording its
// parent again, and reparentHoldWindow how long the parent test then waits before
// it is allowed to end the launcher. Both are multiples of guardedPollInterval, so
// "still alive after being re-parented" is a statement about the rule rather than
// about a race that had no time to run.
const (
	reparentObserveDelay = 200 * time.Millisecond
	reparentHoldWindow   = 3 * time.Second
)

// guardedPollInterval is the guard's poll interval inside the probe. Production
// uses one second (cmd/host's launcherGuardInterval); the probe shrinks it so the
// case tests the mechanism rather than the wait.
const guardedPollInterval = 20 * time.Millisecond

// guardExitBound is how long the parent waits for the guarded process to end
// after the launcher killed itself: tens of milliseconds of poll plus runner
// scheduling, with an order of magnitude of headroom. It stays far inside
// guardedSelfTimeout, so a missing guard cannot be mistaken for the probe's own
// timeout and a passing run cannot be the probe giving up.
const guardExitBound = 15 * time.Second

// guardedSelfTimeout bounds how long the shim and the guarded process linger when
// the guard is missing. It caps the residue of a red run; the parent's cleanup
// kills them anyway.
const guardedSelfTimeout = 60 * time.Second

// probeStartTimeout bounds waiting for a probe role to publish its pid.
const probeStartTimeout = 60 * time.Second

// launcherProbeBudget bounds the launcher probe end to end.
const launcherProbeBudget = 150 * time.Second

// TestElevatedHostExitsWhenLauncherDies kills the process that started the
// elevated host and asserts the elevated copy goes away on its own, through the
// guard rather than by accident.
func TestElevatedHostExitsWhenLauncherDies(t *testing.T) {
	if launcherProbeRole(t) {
		return
	}
	scratch := t.TempDir()

	res := testproc.Run(t, testproc.Options{
		Budget: launcherProbeBudget,
		Env: append(os.Environ(),
			qrLauncherProbeModeEnv+"=launcher",
			qrLauncherProbeScratchEnv+"="+scratch),
	}, os.Args[0], "-test.run=^TestElevatedHostExitsWhenLauncherDies$", "-test.count=1", "-test.v")
	out := string(res.Combined())
	// The launcher SIGKILLs itself, so a non-zero wait status is expected once it
	// reached that point; reaching it is what LAUNCHER_OK marks.
	if !strings.Contains(out, "LAUNCHER_OK") {
		t.Fatalf("the launcher probe never reached its self-kill (wait error %v):\n%s", res.Err, truncForLog(out))
	}

	shimPID := readProbePID(t, scratch, probeFileShimPID)
	guardedPID := readProbePID(t, scratch, probeFileGuardedPID)
	t.Cleanup(func() {
		terminateStrayProcess(shimPID)
		terminateStrayProcess(guardedPID)
	})

	waitGuardedGone(t, guardedPID)
	if _, err := os.Stat(filepath.Join(scratch, probeFileGuardFired)); err != nil {
		t.Fatalf("the elevated host %d exited but the launcher guard never wrote %s: it died for some other reason, so the guard is not what reclaimed it (guarded log:\n%s)",
			guardedPID, probeFileGuardFired, truncForLog(readProbeFile(t, scratch, probeFileGuardedLog)))
	}
}

// waitGuardedGone asserts the elevated probe ended on its own after its launcher
// was killed, within the bound the guard's poll can meet.
func waitGuardedGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(guardExitBound)
	for {
		if processGone(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the elevated process %d outlived the host that started it via sudo by more than %s: sudo's own parent-death arm stops at the sudo process, so without the launcher watch the privileged copy keeps running as root", pid, guardExitBound)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// launcherProbeRole runs whichever probe role the environment names and reports
// whether this process is a probe at all. Every probe child is started with
// -test.run pointing at the case that launched it, so the role table has to be
// reachable from each of them rather than living inside one case.
func launcherProbeRole(t *testing.T) bool {
	mode := os.Getenv(qrLauncherProbeModeEnv)
	if mode == "" {
		return false
	}
	scratch := mustProbeScratch(t)
	switch mode {
	case "launcher":
		probeLauncherKillsItself(t, scratch)
		t.Fatalf("launcher probe returned instead of killing itself")
	case "shim":
		probeShimSurvivesLauncher(t, scratch)
	case "guarded":
		probeGuardedWatchesLauncher(t, scratch, os.Getenv(qrGuardedReportPPID) == "true")
	case "reparent-outer":
		probeOuterWaitsForSignal(t, scratch)
		t.Fatalf("reparent launcher probe returned instead of killing itself")
	case "reparent-monitor":
		probeMonitorExitsAtOnce(t, scratch)
	default:
		t.Fatalf("unknown %s mode %q", qrLauncherProbeModeEnv, mode)
	}
	return true
}

// TestElevatedHostSurvivesReparenting pins the guard's one false-fire risk: the
// elevated process can be re-parented without the launcher dying. sudo's monitor
// can go away on its own, and a host that runs under a subreaper is adopted the
// moment its supervisor exits, while the process the user started is still sitting
// there. Ending the elevated host on that evidence would kill a working host, so
// the rule is that only the launcher's own disappearance ends it.
//
// The re-parenting here is real rather than simulated: the monitor stand-in starts
// the elevated probe and exits at once, so the probe is adopted by init while the
// launcher lives on. The case first asserts the probe survived that change with the
// launcher alive and no guard fired, then kills the launcher and asserts the probe
// goes with it.
//
// Against a guard that treats a parent change as death, the case fails at the
// survival check: the elevated probe is gone before the launcher ever died.
func TestElevatedHostSurvivesReparenting(t *testing.T) {
	if launcherProbeRole(t) {
		return
	}
	scratch := t.TempDir()

	outer := exec.Command(os.Args[0], "-test.run=^TestElevatedHostSurvivesReparenting$", "-test.count=1", "-test.v")
	outer.Env = append(os.Environ(),
		qrLauncherProbeModeEnv+"=reparent-outer",
		qrLauncherProbeScratchEnv+"="+scratch)
	outer.Stdout = probeLog(t, scratch, probeFileOuterLog)
	outer.Stderr = outer.Stdout
	if err := outer.Start(); err != nil {
		t.Fatalf("start the launcher probe: %v", err)
	}
	outerPID := outer.Process.Pid
	// Whatever happened below, the chain must not outlive the test: asking the
	// launcher to die is the polite end, the signal is the fallback.
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(scratch, probeFileKillNow), []byte("now\n"), 0o600)
		terminateStrayProcess(outerPID)
	})

	guardedPID := readProbePID(t, scratch, probeFileGuardedPID)
	ppidBefore := readProbeInt(t, scratch, probeFileGuardedPPIDBefore)
	t.Cleanup(func() { terminateStrayProcess(guardedPID) })
	waitProbeFile(t, scratch, probeFileOuterArmed)

	// The monitor exits as soon as the chain is up, so the elevated process is
	// adopted elsewhere while the launcher lives. Hold long enough for several poll
	// intervals to have run, then ask what the guard did with that.
	time.Sleep(reparentHoldWindow)
	fired := probeFileExists(filepath.Join(scratch, probeFileGuardFired))
	if processGone(guardedPID) {
		if fired {
			t.Fatalf("the guard ended the elevated host %d after it was re-parented away from %d while the launcher %d was still alive: a parent change is not evidence that the launcher died, and acting on it kills a working host",
				guardedPID, ppidBefore, outerPID)
		}
		t.Fatalf("the re-parented elevated host %d died within %s without the guard firing", guardedPID, reparentHoldWindow)
	}
	if fired {
		t.Fatalf("the guard fired while the launcher was still alive")
	}
	// Surviving proves the scenario was the intended one: the parent really moved.
	ppidAfter := readProbeInt(t, scratch, probeFileGuardedPPIDAfter)
	if ppidBefore == ppidAfter {
		t.Fatalf("the elevated probe %d kept parent %d across the monitor's exit: nothing was re-parented, so this case proved nothing about the guard's reaction",
			guardedPID, ppidBefore)
	}

	// Now take the launcher away for real, and reap it the way the user's shell
	// would: an unreaped zombie still answers signal 0, so the guard is only
	// expected to act once the process is actually gone.
	if err := os.WriteFile(filepath.Join(scratch, probeFileKillNow), []byte("now\n"), 0o600); err != nil {
		t.Fatalf("ask the launcher to die: %v", err)
	}
	reaped := make(chan error, 1)
	go func() { reaped <- outer.Wait() }()
	select {
	case <-reaped:
	case <-time.After(probeStartTimeout):
		t.Fatalf("the launcher probe %d did not end after the kill signal", outerPID)
	}

	waitGuardedGone(t, guardedPID)
	if _, err := os.Stat(filepath.Join(scratch, probeFileGuardFired)); err != nil {
		t.Fatalf("the elevated host %d exited but the launcher guard never wrote %s: it died for some other reason (guarded log:\n%s)",
			guardedPID, probeFileGuardFired, truncForLog(readProbeFile(t, scratch, probeFileGuardedLog)))
	}
}

// waitProbeFile waits for a probe role to publish a marker.
func waitProbeFile(t *testing.T, scratch, name string) {
	t.Helper()
	deadline := time.Now().Add(probeStartTimeout)
	path := filepath.Join(scratch, name)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe file %s never appeared within %s (outer log:\n%s)", name, probeStartTimeout,
				truncForLog(readProbeFile(t, scratch, probeFileOuterLog)))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// readProbeInt reads a number a probe published, including pid 1 (init adopts a
// re-parented process, so the value the parent test is looking for can legitimately
// be the smallest pid there is).
func readProbeInt(t *testing.T, scratch, name string) int {
	t.Helper()
	deadline := time.Now().Add(probeStartTimeout)
	var lastErr error
	for {
		if raw, err := os.ReadFile(filepath.Join(scratch, name)); err == nil {
			value, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if convErr == nil && value >= 1 {
				return value
			}
			lastErr = convErr
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe file %s never carried a usable value (last error %v) (outer log:\n%s)", name, lastErr,
				truncForLog(readProbeFile(t, scratch, probeFileOuterLog)))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// mustProbeScratch returns the scratch directory the parent handed to a probe
// role, so a red run leaves no files behind (os.Exit would skip a child-side
// t.TempDir cleanup anyway).
func mustProbeScratch(t *testing.T) string {
	t.Helper()
	scratch := os.Getenv(qrLauncherProbeScratchEnv)
	if scratch == "" {
		t.Fatalf("%s must name a directory owned by the parent test", qrLauncherProbeScratchEnv)
	}
	return scratch
}

// probeLauncherKillsItself stands in for the host the user started: it sets the
// chain up, confirms the elevated side is alive, and then takes an uncatchable
// signal. Returning normally would run deferred cleanup, which is not what a
// SIGKILL or a crash does.
func probeLauncherKillsItself(t *testing.T, scratch string) {
	shim := exec.Command(os.Args[0], "-test.run=^TestElevatedHostExitsWhenLauncherDies$", "-test.count=1")
	shim.Env = append(os.Environ(),
		qrLauncherProbeModeEnv+"=shim",
		qrLauncherProbeScratchEnv+"="+scratch,
		qrLauncherProbeLauncherEnv+"="+strconv.Itoa(os.Getpid()))
	shim.Stdout = probeLog(t, scratch, probeFileShimLog)
	shim.Stderr = shim.Stdout
	if err := shim.Start(); err != nil {
		t.Fatalf("start the sudo stand-in: %v", err)
	}
	if err := os.WriteFile(filepath.Join(scratch, probeFileShimPID), []byte(strconv.Itoa(shim.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write stand-in pid: %v", err)
	}

	guardedPID := readProbePID(t, scratch, probeFileGuardedPID)
	deadline := time.Now().Add(probeStartTimeout)
	for processGone(guardedPID) {
		if time.Now().After(deadline) {
			t.Fatalf("the elevated probe %d never stayed alive before the launcher died:\n%s", guardedPID, truncForLog(readProbeFile(t, scratch, probeFileGuardedLog)))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(scratch, probeFileGuardFired)); err == nil {
		t.Fatalf("the launcher guard fired while the launcher was still alive")
	}
	fmt.Println("LAUNCHER_OK")
	_ = os.Stdout.Sync()
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	time.Sleep(10 * time.Second)
	t.Fatalf("SIGKILL did not end the launcher process")
}

// probeShimSurvivesLauncher stands in for sudo's monitor: it starts the guarded
// process and then stays alive until that process ends, so the guarded process is
// never reparented while the launcher's death is being noticed.
func probeShimSurvivesLauncher(t *testing.T, scratch string) {
	guarded := startGuardedProbe(t, scratch, "TestElevatedHostExitsWhenLauncherDies", false)
	// The reap is the monitor's job, not the parent test's: the guarded pid is two
	// levels down and unreachable from there. guardedSelfTimeout in the guarded
	// process bounds this wait when the guard is missing.
	err := guarded.Wait()
	fmt.Printf("shim: guarded %d returned: %v\n", guarded.Process.Pid, err)
}

// probeGuardedWatchesLauncher is the elevated host: arm the guard on the launcher
// pid and then stay alive forever, so the only way it can end inside the
// assertion window is the guard firing.
func probeGuardedWatchesLauncher(t *testing.T, scratch string, reportParent bool) {
	if err := os.WriteFile(filepath.Join(scratch, probeFileGuardedPID), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatalf("write elevated pid: %v", err)
	}
	if reportParent {
		// Let the case see that this process really was re-parented while it
		// watched. The "after" file is rewritten on a ticker rather than once: the
		// monitor's own exit takes an unpredictable moment (a race-instrumented
		// binary is slower to leave), and a single snapshot could easily be taken
		// while its parent was still there, which the case would then read as "never
		// re-parented".
		writeProbeText(scratch, probeFileGuardedPPIDBefore, os.Getppid())
		go func() {
			for tick := time.NewTicker(reparentObserveDelay); ; {
				<-tick.C
				writeProbeText(scratch, probeFileGuardedPPIDAfter, os.Getppid())
			}
		}()
	}
	launcherPID, err := strconv.Atoi(os.Getenv(qrLauncherProbeLauncherEnv))
	if err != nil || launcherPID <= 1 {
		t.Fatalf("bad %s %q", qrLauncherProbeLauncherEnv, os.Getenv(qrLauncherProbeLauncherEnv))
	}
	stop := LauncherGuard(launcherPID, guardedPollInterval, func() {
		_ = os.WriteFile(filepath.Join(scratch, probeFileGuardFired), []byte("fired\n"), 0o600)
		_ = os.Stdout.Sync()
		os.Exit(0)
	})
	defer stop()
	time.Sleep(guardedSelfTimeout)
	fmt.Println("GUARD_NEVER_FIRED")
	_ = os.Stdout.Sync()
	os.Exit(3)
}

// startGuardedProbe launches the elevated-side probe under the named case, armed
// with the launcher pid this process was handed.
func startGuardedProbe(t *testing.T, scratch, testName string, reportParent bool) *exec.Cmd {
	t.Helper()
	guarded := exec.Command(os.Args[0], "-test.run=^"+testName+"$", "-test.count=1")
	guarded.Env = append(os.Environ(),
		qrLauncherProbeModeEnv+"=guarded",
		qrLauncherProbeScratchEnv+"="+scratch,
		qrLauncherProbeLauncherEnv+"="+os.Getenv(qrLauncherProbeLauncherEnv),
		qrGuardedReportPPID+"="+strconv.FormatBool(reportParent))
	guarded.Stdout = probeLog(t, scratch, probeFileGuardedLog)
	guarded.Stderr = guarded.Stdout
	if err := guarded.Start(); err != nil {
		t.Fatalf("start the elevated probe: %v", err)
	}
	return guarded
}

// probeOuterWaitsForSignal stands in for an outer host that stays alive: it builds
// the chain, reports that it did, and only takes the uncatchable signal when the
// parent test asks. Everything the case is about happens while this process runs.
func probeOuterWaitsForSignal(t *testing.T, scratch string) {
	monitor := exec.Command(os.Args[0], "-test.run=^TestElevatedHostSurvivesReparenting$", "-test.count=1")
	monitor.Env = append(os.Environ(),
		qrLauncherProbeModeEnv+"=reparent-monitor",
		qrLauncherProbeScratchEnv+"="+scratch,
		qrLauncherProbeLauncherEnv+"="+strconv.Itoa(os.Getpid()))
	monitor.Stdout = probeLog(t, scratch, probeFileOuterLog)
	monitor.Stderr = monitor.Stdout
	if err := monitor.Start(); err != nil {
		t.Fatalf("start the monitor stand-in: %v", err)
	}
	// The chain is up once the elevated process published its pid.
	readProbePID(t, scratch, probeFileGuardedPID)
	if err := os.WriteFile(filepath.Join(scratch, probeFileOuterArmed), []byte("armed\n"), 0o600); err != nil {
		t.Fatalf("write the armed marker: %v", err)
	}
	deadline := time.Now().Add(guardedSelfTimeout)
	for time.Now().Before(deadline) {
		if probeFileExists(filepath.Join(scratch, probeFileKillNow)) {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			time.Sleep(10 * time.Second)
			t.Fatalf("SIGKILL did not end the launcher process")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the parent never asked the launcher to die")
}

// probeMonitorExitsAtOnce is sudo's monitor going away while the launcher lives,
// which is what re-parents the elevated process: returning ends this process, so the
// guarded child is adopted elsewhere rather than by the launcher.
//
// It waits for the elevated probe to record its parent first. The probe needs a
// moment to start, and a monitor that vanished immediately would leave it adopted
// before it could observe the change, turning the case into a check of nothing.
func probeMonitorExitsAtOnce(t *testing.T, scratch string) {
	guarded := startGuardedProbe(t, scratch, "TestElevatedHostSurvivesReparenting", true)
	waitProbeFile(t, scratch, probeFileGuardedPPIDBefore)
	fmt.Printf("monitor: elevated probe %d recorded parent %d, monitor exits now\n", guarded.Process.Pid, os.Getpid())
	_ = os.Stdout.Sync()
}

// probeFileExists reports whether a probe marker file is there yet.
func probeFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// probeLog opens one probe role's log file inside the parent's scratch dir so a
// failure can be read back with the pids.
func probeLog(t *testing.T, scratch, name string) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(scratch, name))
	if err != nil {
		t.Fatalf("create probe log %s: %v", name, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// readProbePID reads a pid a probe role published about itself.
func readProbePID(t *testing.T, scratch, name string) int {
	t.Helper()
	deadline := time.Now().Add(probeStartTimeout)
	var lastErr error
	for {
		if raw, err := os.ReadFile(filepath.Join(scratch, name)); err == nil {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if convErr == nil && pid > 1 {
				return pid
			}
			lastErr = convErr
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe file %s never carried a usable pid (last error %v):\n%s", name, lastErr, truncForLog(readProbeFile(t, scratch, probeFileShimLog)))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// writeProbeText publishes one probe observation. A failure is dropped on purpose:
// the writer can be a goroutine with no *testing.T, and the parent test reads the
// file back and says what is missing.
func writeProbeText(scratch, name string, value int) {
	_ = os.WriteFile(filepath.Join(scratch, name), []byte(strconv.Itoa(value)+"\n"), 0o600)
}

// readProbeFile returns a probe log's text for a failure message.
func readProbeFile(t *testing.T, scratch, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(scratch, name))
	if err != nil {
		return fmt.Sprintf("(%s unreadable: %v)", name, err)
	}
	return string(raw)
}

// TestElevationArgsCarriesLauncherPID pins the handoff channel: sudo's default
// env_reset strips environment variables (the resolved server address already has
// to travel as --server for the same reason), so the launcher pid goes on the
// command line. The only new token is a number this process knows about itself.
//
// Its position is not the --server rule. --server lets a caller-provided value
// win because that value is a setting; --launcher-pid is not a setting, so the
// ordering is asserted only to keep the pair ahead of the caller's arguments and
// TestElevationArgsOverridesCallerLauncherPID pins who wins.
func TestElevationArgsCarriesLauncherPID(t *testing.T) {
	args := ElevationArgs("/opt/quickrelay/host", []string{"--server", "https://relay.test"}, 4242)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--launcher-pid") || !strings.Contains(joined, " 4242") {
		t.Fatalf("ElevationArgs = %v, want the launcher pid handed to the elevated child", args)
	}
	at := indexArg(args, "--launcher-pid")
	if at < 0 || at+1 >= len(args) || args[at+1] != "4242" {
		t.Fatalf("ElevationArgs = %v, want --launcher-pid followed by its value", args)
	}
	serverAt := indexArg(args, "--server")
	if serverAt < 0 || at > serverAt {
		t.Fatalf("ElevationArgs = %v, want the internal flags ahead of the caller's arguments", args)
	}
	if got := ElevationArgs("/opt/qr/host", []string{"--server", "https://relay.test"}, 0); indexArg(got, "--launcher-pid") >= 0 {
		t.Fatalf("ElevationArgs with no launcher pid = %v, want the pair omitted rather than a bogus value", got)
	}
}

// TestElevationArgsOverridesCallerLauncherPID pins the trust boundary. Go's flag
// package keeps the last value it parses, so under the --server ordering an outer
// host started with --launcher-pid 0 would hand the elevated child a value that
// disarms the watch (a root host that outlives everything able to reach it), and a
// pid that is about to die would make it quit on its own. Our own value has to be
// the only one on the command line, whatever the caller passed and in whatever
// spelling.
//
// The negative entry is not about a usable pid (the child would refuse it anyway); it
// is about the strip. Go's flag package gives a non-bool flag the next argument as its
// value whether or not that argument starts with a dash, so a caller that typed
// `--launcher-pid -5` created one flag whose value is -5, and dropping only the name
// turns the leftover into an orphan token that fails the child's flag parsing.
func TestElevationArgsOverridesCallerLauncherPID(t *testing.T) {
	const ours = 4242
	args := ElevationArgs("/opt/qr/host", []string{
		"--launcher-pid", "0",
		"--server", "https://relay.test",
		"-launcher-pid=7",
		"--launcher-pid", "9",
		"--launcher-pid=11",
		"--launcher-pid", "-5",
		"--session-ttl", "10m",
	}, ours)

	var seen []string
	for i, a := range args {
		name := a
		if eq := strings.Index(a, "="); eq >= 0 {
			name = a[:eq]
		}
		if strings.TrimLeft(name, "-") == "launcher-pid" {
			seen = append(seen, strings.Join(args[i:min(i+2, len(args))], "="))
		}
	}
	if len(seen) != 1 {
		t.Fatalf("ElevationArgs = %v, want exactly one launcher-pid token, found %v", args, seen)
	}
	if args[indexArg(args, "--launcher-pid")+1] != strconv.Itoa(ours) {
		t.Fatalf("ElevationArgs = %v, want the elevated child to watch pid %d", args, ours)
	}
	// Everything that is not ours still reaches the child, in order.
	if indexArg(args, "--server") < 0 || indexArg(args, "https://relay.test") < 0 ||
		indexArg(args, "--session-ttl") < 0 || indexArg(args, "10m") < 0 {
		t.Fatalf("ElevationArgs = %v, want the caller's other arguments preserved", args)
	}
	// A stripped flag takes its value with it whatever the value looks like. Go's
	// flag package reads the next argument as a non-bool flag's value without looking
	// at it, so for the child `--launcher-pid -5` is one flag, not a flag followed by
	// another token: leaving that -5 behind hands the elevated host an orphan it
	// cannot parse (flag error, exit 2) instead of dropping it together with the flag
	// it belonged to.
	if orphan := indexArg(args, "-5"); orphan >= 0 {
		t.Fatalf("ElevationArgs = %v, want the value of a stripped --launcher-pid gone with it: the -5 at index %d reaches the child as an orphan token and fails its flag parsing", args, orphan)
	}
	wantPreserved := []string{"--server", "https://relay.test", "--session-ttl", "10m"}
	if len(args) < len(wantPreserved) {
		t.Fatalf("ElevationArgs = %v, want the caller's other arguments to survive", args)
	}
	if got := strings.Join(args[len(args)-len(wantPreserved):], " "); got != strings.Join(wantPreserved, " ") {
		t.Fatalf("ElevationArgs tail = %q, want %q: only the launcher-pid flags and their values may be dropped, and everything else keeps its order", got, strings.Join(wantPreserved, " "))
	}
	// A value we cannot vouch for hands the child nothing, rather than whatever the
	// caller happened to pass.
	if got := ElevationArgs("/opt/qr/host", []string{"--launcher-pid", "0"}, 0); indexArg(got, "--launcher-pid") >= 0 ||
		strings.Contains(strings.Join(got, " "), "launcher-pid") {
		t.Fatalf("ElevationArgs with no usable launcher pid = %v, want the flag dropped entirely", got)
	}
}

// indexArg returns the position of the first argument equal to want, or -1.
func indexArg(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}
