//go:build windows

package host

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows process reclamation (item 225 entry 3).
//
// Before this, killing a command meant `taskkill /F /T <pid>` and a host that
// was force-killed or crashed left its shells running: docs/known-limitations.md
// recorded both as boundaries. Two job objects, each created with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, replace that:
//
//   - one host-wide job the host puts itself into before the first command
//     starts. A process inherits its parent's job chain at creation, so every
//     command (and everything below it) is a member from the first instruction
//     it runs; when the host dies, the OS closes its handle table and the kernel
//     terminates everything still in the job. Nothing the host started can
//     outlive it, and that holds for a crash, SIGKILL and power loss alike,
//     which is the path that needs no cooperation from the dying process.
//   - one job per command, so the kill paths stay scoped to the command they
//     were asked to stop. This is why the host does not get by with a single
//     job: TerminateJobObject takes the whole job, so a shared job would end
//     every command of every session (and the sibling-survival case
//     TestKillProcessTreeReapsOneCommandTreeOnly pins exactly that).
//
// Neither path addresses a process by pid, which also closes the pid-reuse
// window the old taskkill branch left open (see killProcessTree).

// jobTerminateExitCode is the status TerminateJobObject gives the processes it
// ends. 1 is what Go's os.Process.Kill already produced (TerminateProcess is
// called with 1), so the Windows termination convention the audit and
// known-limitations docs pin does not move.
const jobTerminateExitCode = 1

// stillActiveExitCode (STILL_ACTIVE) is what GetExitCodeProcess reports for a process
// that is still running; any other value is the code it exited with. package syscall
// and x/sys/windows do not export it.
const stillActiveExitCode = 259

// procJob is one command's reclamation scope.
type procJob struct {
	handle windows.Handle
	// once guards the terminate-and-close so a command that is both killed and
	// cleared cannot close the handle twice: a recycled handle number would be
	// somebody else's object.
	once sync.Once
}

// commandJobs maps a started command to its job. The command is the key the
// platform-neutral kill and clear paths already have in hand, so the
// killProcessTree signature (and with it item 209's single-reaper contract)
// stays as it is.
var commandJobs = struct {
	mu sync.Mutex
	m  map[*exec.Cmd]*procJob
}{m: make(map[*exec.Cmd]*procJob)}

// hostJobState holds the host-wide job. Its handle is deliberately never closed:
// the kill-on-close limit is the mechanism, and the OS drops the handle when the
// process ends, which is precisely when the reclamation must happen.
var hostJobState struct {
	once   sync.Once
	handle windows.Handle
	err    error
}

// newKillOnCloseJob creates a job object that terminates its members when its
// last handle closes.
func newKillOnCloseJob(label string) (windows.Handle, error) {
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("host: create %s job object: %w", label, err)
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	// Only KILL_ON_JOB_CLOSE is set: no memory, time, affinity or UI limits, so
	// the command behaves exactly as it did outside the job apart from being
	// reclaimable. Breakaway is not allowed either, which is what stops a
	// command from opting out of reclamation.
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(handle, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		// An empty job: closing it cannot terminate any process.
		_ = windows.CloseHandle(handle)
		return 0, fmt.Errorf("host: set kill-on-close limit on %s job object: %w", label, err)
	}
	return handle, nil
}

// ensureHostJob joins the host process itself to the host-wide job, once per
// process.
//
// The sync.Once also caches the first failure, which is the point of the wording in
// docs/known-limitations.md ("强杀与崩溃路径的进程回收", Windows 段末): if the job cannot be
// created or the host cannot join it, every later command fails the same way (startCommand
// asks here first and returns the error), and the only recovery is restarting the host
// process. Retrying per command was deliberately not added: nothing in this path changes
// state that a later call could succeed against (the limits are set on a handle this
// process would have to obtain again), so a retry only repeats a call the OS already refused
// while making "which command failed and why" harder to read. The fail-closed choice itself
// stays: a command never runs unmanaged.
func ensureHostJob() error {
	hostJobState.once.Do(func() {
		handle, err := newKillOnCloseJob("host")
		if err != nil {
			hostJobState.err = err
			return
		}
		self, err := windows.GetCurrentProcess()
		if err != nil {
			_ = windows.CloseHandle(handle)
			hostJobState.err = fmt.Errorf("host: open own process: %w", err)
			return
		}
		// Windows 8 and later let a process join an extra job as long as that
		// job is empty, which it is: a host started inside somebody else's job
		// (service controller, CI runner) still gets its own reclamation scope.
		if err := windows.AssignProcessToJobObject(handle, self); err != nil {
			_ = windows.CloseHandle(handle)
			hostJobState.err = fmt.Errorf("host: join own job object: %w", err)
			return
		}
		hostJobState.handle = handle
	})
	return hostJobState.err
}

// startCommand starts cmd inside its own kill-on-close job.
//
// The contract: nil means the process is running and inside the job, or had already
// exited before it could be joined (nothing left for this job to reclaim); an error
// means no process is left running. There is deliberately no "started but unmanaged"
// outcome for a process that is still alive - the point of this file is that the host
// never keeps a process it cannot reclaim, and the old `taskkill /F /T` branch is gone
// with it, so a command outside a job could only ever be killed at its own process.
// When a live process could not be joined, it is killed and reaped here; that stays
// the one and only Wait for that exec.Cmd, because every caller returns on the error
// without waiting.
func startCommand(cmd *exec.Cmd) error {
	if err := ensureHostJob(); err != nil {
		return err
	}
	handle, err := newKillOnCloseJob("command")
	if err != nil {
		return err
	}
	job := &procJob{handle: handle}
	if err := cmd.Start(); err != nil {
		// Go's Start closed the parent ends of the caller's pipes, and nothing
		// entered this job, so closing it cannot terminate a process.
		job.terminateAndClose()
		return err
	}
	if err := job.join(cmd.Process.Pid); err != nil {
		job.terminateAndClose()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("host: assign command to job object: %w", err)
	}
	commandJobs.mu.Lock()
	commandJobs.m[cmd] = job
	commandJobs.mu.Unlock()
	return nil
}

// join puts the process pid names into the job.
//
// The job is attached after CreateProcess returned rather than at creation with
// PROC_THREAD_ATTRIBUTE_JOB_LIST, because the path is not reachable from
// os/exec: package syscall builds its own two-attribute list (parent process and
// handle list) inside StartProcess and exposes no slot for a third (see
// syscall/exec_windows.go), and os/exec.Cmd only takes a syscall.SysProcAttr.
// Residual window, and what falls into it concretely: a grandchild forked between
// the process coming into existence and this call belongs to the host job (that
// membership was inherited at creation) but not to the command's own job, so
// neither reclamation path that works at command scope reaches it - not the
// mid-session kill (killProcessTree terminates this command's job) and not session
// teardown (commandScopes.releaseAll terminates the same handles). Windows has no
// parent-death signal either, so the command exiting does not take it down: the one
// thing that ends it is the host process ending, when the host job's last handle
// closes and KILL_ON_JOB_CLOSE fires. The escape is therefore bounded by the host's
// lifetime, not by the session's.
//
// How wide the window is was not measured, and a measurement would not describe
// this implementation: pinning it needs a join that is deliberately delayed (which
// is not the code that ships) plus a fork loop in the child, and the count that
// comes out is a scheduling artifact of that rig. What can be said from the shape
// of the code is weaker but firm - the join runs on the same goroutine right after
// Start returns, while the new process still has to map its image and load
// PowerShell before it can fork at all, so a real command reaching a fork inside
// those microseconds is not a path this project exercises.
// A join that finds the process already gone is not a failure. See the note above
// for why that state exists and what it leaves reclaimed.
func (j *procJob) join(pid int) error {
	// PROCESS_SET_QUOTA and PROCESS_TERMINATE are the rights
	// AssignProcessToJobObject requires; PROCESS_QUERY_LIMITED_INFORMATION is asked
	// for so a failed assign can be told apart from an already-finished command.
	// The pid comes straight from a process this call created and Go still holds a
	// handle to, so it cannot have been recycled yet.
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		// ERROR_INVALID_PARAMETER is what a pid that no longer names a process
		// reports: the command ran and finished in the window between CreateProcess
		// and here, so there is nothing left to join.
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return fmt.Errorf("host: open command process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(j.handle, process); err != nil {
		if !processRunning(process) {
			// The command exited before it could be assigned. Reporting an error
			// here would turn a command that ran successfully into a start failure
			// (runFresh answers 127 with error text), which is the wrong direction:
			// what has to be reclaimed is a running process, and there is none.
			return nil
		}
		return fmt.Errorf("host: assign command process %d to job object: %w", pid, err)
	}
	return nil
}

// processRunning reports whether the process behind this handle is still running. A
// process that has exited reports its real exit code rather than STILL_ACTIVE, whether
// or not anybody has collected it yet. A failed query is reported as running so the
// caller keeps its fail-closed path: guessing "gone" would let an unmanaged process
// through, which is the outcome this file exists to prevent.
func processRunning(process windows.Handle) bool {
	var code uint32
	if err := windows.GetExitCodeProcess(process, &code); err != nil {
		return true
	}
	return code == stillActiveExitCode
}

// terminateAndClose ends every process in the job and releases the handle. Safe
// to call twice and safe to call concurrently with itself.
func (j *procJob) terminateAndClose() {
	j.once.Do(func() {
		// Terminating first and closing second is not redundant: terminate acts
		// now even if some other handle to the job were still open, and closing
		// is what releases the object once the command exited on its own.
		// Errors are dropped here deliberately rather than swallowed for
		// convenience: this is the kill path, whose contract (killProcessTree)
		// is to kill without reporting and without waiting, so there is nobody
		// to hand an error to, and a job whose terminate failed still has its
		// members terminated by the host-wide job when the host exits.
		_ = windows.TerminateJobObject(j.handle, jobTerminateExitCode)
		_ = windows.CloseHandle(j.handle)
	})
}

// takeCommandJob removes and returns the job registered for cmd (nil when the
// command never got one, which is the case on the paths where startCommand
// failed).
func takeCommandJob(cmd *exec.Cmd) *procJob {
	if cmd == nil {
		return nil
	}
	commandJobs.mu.Lock()
	defer commandJobs.mu.Unlock()
	job := commandJobs.m[cmd]
	delete(commandJobs.m, cmd)
	return job
}

// commandScopes keeps the jobs of commands that finished on their own while the
// session still runs, so their leftovers are reclaimed at session teardown rather
// than never. The zero value is ready to use.
//
// dead marks a session whose teardown has already drained this list. It belongs
// here rather than coming from sshService because draining and handing over have to
// be ordered against each other, and this mutex is the only thing the two share: a
// command that returns while the session is being torn down either gets its job in
// before the drain (the drain takes it) or after it (the handover sees dead and
// releases the job on the spot). Without that second half the job would land in a
// list nobody drains again, and the process it exists to reclaim would wait for the
// host to exit - the one outcome this layer was added to prevent.
type commandScopes struct {
	mu   sync.Mutex
	dead bool
	jobs []*procJob
}

// detach is called when the host stops tracking a command, which a returning
// handler does after its Wait - possibly after teardown already ran. The job stays
// open while the session lives (it may still hold processes the command left
// behind) and is reclaimed with the rest of the session; after teardown there is no
// later drain, so it ends here.
func (s *commandScopes) detach(cmd *exec.Cmd) {
	job := takeCommandJob(cmd)
	if job == nil {
		return
	}
	s.mu.Lock()
	dead := s.dead
	if !dead {
		s.jobs = append(s.jobs, job)
	}
	s.mu.Unlock()
	if dead {
		job.terminateAndClose()
	}
}

// releaseAll ends every job that outlived its tracked command and closes this
// session against later handovers. A process a command left behind must not
// outlive the session that started it, the same promise the persistent shell
// already kept.
func (s *commandScopes) releaseAll() {
	for {
		s.mu.Lock()
		s.dead = true
		jobs := s.jobs
		s.jobs = nil
		s.mu.Unlock()
		for _, job := range jobs {
			job.terminateAndClose()
		}
		// Re-check rather than trust the first drain. The dead flag above is what
		// stops a later handover from appending at all (detach releases those jobs
		// itself), so normally this loop runs once; the second look is what makes the
		// postcondition - this list is empty when teardown returns - something the code
		// guarantees instead of something that follows from reading the flag correctly.
		s.mu.Lock()
		remaining := len(s.jobs)
		s.mu.Unlock()
		if remaining == 0 {
			return
		}
	}
}
