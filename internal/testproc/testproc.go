// Package testproc is a test-only helper (no product code imports it) that
// runs external helper processes with a hard bound. Every run carries a total
// deadline, kills the whole child process tree when the deadline fires (a
// direct process-group signal on POSIX, taskkill /T on Windows), and caps the
// wait on the child's stdout/stderr pipes (Cmd.WaitDelay) so a grandchild that
// outlives the kill cannot hold Wait open forever. This mirrors the helpers
// item #39 established in internal/host/powershell_test.go: a stuck docker,
// python or bash must fail its own test case with a tail of output instead of
// dragging the whole package into the go-test global timeout, where the
// failure context is lost.
package testproc

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// DefaultGrace bounds Wait after the deadline kills the process tree: a
// grandchild that survives the tree kill can hold the pipes open, and Wait
// still returns at this bound.
const DefaultGrace = 3 * time.Second

// killGrace bounds the external tree-kill command on Windows (taskkill /F /T)
// so a stuck taskkill cannot hold Cancel, and therefore Wait, past its budget.
// The POSIX tree kill is a direct syscall (killtree_unix.go) and needs no
// external command or timeout of its own.
const killGrace = 2 * time.Second

// tailBytes caps each stream in a timeout failure message: a hung process may
// have written far more than a test log can carry.
const tailBytes = 2000

// Options configures one bounded run.
type Options struct {
	// Budget is the total deadline for the command (start to exit). It must
	// be positive; pick it from a measured distribution of the command with a
	// stated multiple, like the #39 budgets do.
	Budget time.Duration
	// Grace overrides DefaultGrace when positive.
	Grace time.Duration
	// Dir and Env mirror exec.Cmd.Dir / exec.Cmd.Env. An empty Env means the
	// test process environment is inherited.
	Dir string
	Env []string
}

// Result is the outcome of a bounded run. TimedOut marks a deadline kill: the
// child was still running when the budget expired and was killed. Err keeps
// the raw wait error for the caller's own assertions. TreeKilled reports
// whether the platform tree kill (SIGKILL to the child's own process group on
// POSIX, taskkill /F /T on Windows) actually succeeded when the deadline
// fired: when it is false (the child had no group of its own, or taskkill was
// missing or failed) only the direct child was killed, and a grandchild that
// outlives the child is unblocked by WaitDelay closing the pipes - the
// timeout message says which case happened.
type Result struct {
	Stdout     []byte
	Stderr     []byte
	Err        error // nil, *exec.ExitError, or a start error; see TimedOut
	TimedOut   bool
	TreeKilled bool
}

// Combined returns stdout followed by stderr for failure messages that want
// the whole picture. The streams are concatenated, not interleaved: a migrated
// caller that used CombinedOutput keeps substring assertions, never ordering.
func (r Result) Combined() []byte {
	out := make([]byte, 0, len(r.Stdout)+len(r.Stderr))
	out = append(out, r.Stdout...)
	out = append(out, r.Stderr...)
	return out
}

// ExitCode reports the child's exit code, or -1 when it never ran, was killed,
// or exited without a status.
func (r Result) ExitCode() int {
	var exitErr *exec.ExitError
	if errors.As(r.Err, &exitErr) {
		return exitErr.ExitCode()
	}
	if r.Err == nil {
		return 0
	}
	return -1
}

// Run starts name with args under opts and waits for it. A command that
// outlives its budget is killed (with its process tree, best effort) and the
// test fails immediately with the deadline, the wait error and rune-safe tails
// of both streams, so a hang names itself instead of timing out the package.
// Non-zero exits are returned for the caller to assert on.
func Run(t *testing.T, opts Options, name string, args ...string) Result {
	t.Helper()
	res := RunQuiet(opts, name, args...)
	if res.TimedOut {
		t.Fatalf("%s timed out after %s (%s, wait error: %v)\nstdout tail:\n%s\nstderr tail:\n%s",
			name, opts.Budget, res.killDescription(), res.Err, tailUTF8(res.Stdout, tailBytes), tailUTF8(res.Stderr, tailBytes))
	}
	if res.Err != nil && !isExitError(res.Err) {
		t.Fatalf("run %s: %v\nstdout tail:\n%s\nstderr tail:\n%s",
			name, res.Err, tailUTF8(res.Stdout, tailBytes), tailUTF8(res.Stderr, tailBytes))
	}
	return res
}

// RunQuiet is Run without the t.Fatalf on timeout: tests that pin the bound
// itself (a stub that hangs must come back inside budget+grace) inspect
// TimedOut themselves.
func RunQuiet(opts Options, name string, args ...string) Result {
	budget := opts.Budget
	if budget <= 0 {
		panic("testproc: Options.Budget must be positive")
	}
	grace := opts.Grace
	if grace <= 0 {
		grace = DefaultGrace
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if opts.Dir != "" {
		cmd.Dir = opts.Dir
	}
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	cmd.SysProcAttr = setpgidAttr()
	// cancelCalled/treeKilled are written only inside Cancel, which watchCtx
	// runs before it delivers its result to Wait; cmd.Run returning
	// happens-after that, so both reads below are synchronized.
	var cancelCalled, treeKilled bool
	cmd.Cancel = func() error {
		cancelCalled = true
		var err error
		treeKilled, err = killTree(cmd)
		return err
	}
	cmd.WaitDelay = grace
	// lockedBuffer rather than bytes.Buffer: when the deadline fires the
	// failure message reads the buffers while the pipe-copy goroutines may
	// still be draining them, which the race detector flags on bytes.Buffer.
	var outBuf, errBuf lockedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	res := Result{Stdout: outBuf.Bytes(), Stderr: errBuf.Bytes(), Err: err, TreeKilled: treeKilled}
	// Same attribution rule as #39's runPersistentSequenceWithin: an error
	// while the deadline has passed is the bound firing. One refinement over
	// #39: if the child raced to a real non-zero exit within the same tick
	// and watchCtx delivered its result before the deadline was seen (so
	// Cancel never ran, cancelCalled false), that exit is the child's own,
	// not the bound - it stays an ordinary *exec.ExitError for the caller.
	// Known narrow boundary: when the child exits in the very same tick as
	// the deadline and watchCtx's select picks <-ctx.Done(), Cancel still
	// runs (cancelCalled true) and the exit is attributed to the bound. That
	// window is narrower than #39's rule and is accepted rather than
	// distinguishing the two outcomes further.
	if err != nil && ctx.Err() == context.DeadlineExceeded && cancelCalled {
		res.TimedOut = true
	}
	return res
}

// killDescription names what was actually killed when the deadline fired: the
// whole tree when the platform tree kill succeeded, or only the direct child
// when the child had no process group of its own or the Windows taskkill was
// missing or failed (then WaitDelay, not a tree kill, is what unblocks the
// pipes).
func (r Result) killDescription() string {
	if r.TreeKilled {
		return "process tree killed"
	}
	return "direct child kill only: no own process group, or tree-kill failed"
}

// isExitError reports whether err is the child exiting with a non-zero status
// (as opposed to a start failure).
func isExitError(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr)
}

// setpgidAttr returns the SysProcAttr that puts the child in its own process
// group on POSIX so killTree can take the whole tree. Setpgid exists only in
// the POSIX syscall.SysProcAttr while this file also builds on Windows, so the
// field is set by name, the same way persistentSequenceSysProcAttr in
// internal/host/powershell_test.go does it; on Windows the field is absent and
// taskkill /T does the tree kill.
func setpgidAttr() *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{}
	if field := reflect.ValueOf(attr).Elem().FieldByName("Setpgid"); field.IsValid() && field.Kind() == reflect.Bool {
		field.SetBool(true)
	}
	return attr
}

// killTree kills the child and, best effort, its descendants through the
// platform killProcessGroup (SIGKILL to the child's own process group on
// POSIX, taskkill /F /T bounded by killGrace on Windows). Its outcome is
// reported back as treeKilled rather than only logged: when the child had no
// group of its own or taskkill was missing or failed, only the direct
// Process.Kill runs and a surviving grandchild can hold the pipes only until
// WaitDelay. The Cancel error is Process.Kill's, so exec treats the cancel as
// successful whenever the direct child itself was killed.
func killTree(cmd *exec.Cmd) (treeKilled bool, cancelErr error) {
	if cmd == nil || cmd.Process == nil {
		return false, nil
	}
	treeKilled = killProcessGroup(cmd.Process.Pid) == nil
	return treeKilled, cmd.Process.Kill()
}

// errNoOwnGroup reports that the child has no process group of its own to
// signal: syscall.Getpgid failed (the process is already gone), or its group
// is not led by the child (Setpgid did not take effect, so the child shares
// the test process's group, which must never be signalled). Only the direct
// child is killed in that case, so killTree reports treeKilled=false. Shared
// here rather than in killtree_unix.go so the test referencing it also
// compiles on Windows.
var errNoOwnGroup = errors.New("no own process group to signal")

// tailUTF8 keeps the last max bytes of b, advancing past any continuation
// byte so a truncated Chinese message cannot leak half a rune into the test
// log. Bytes are the only cap (#39's tailForLog also limits line count; here
// two 2000-byte tails bound the message at ~4 KB, which is what the failure
// line can carry, and the marker anchors to the rune boundary).
func tailUTF8(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	s := b[len(b)-max:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

// lockedBuffer is a bytes.Buffer with a mutex, so the pipe-copy goroutines and
// a timeout failure message can touch it concurrently without tripping the
// race detector.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}
