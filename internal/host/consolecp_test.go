package host

import (
	"context"
	"io"
	"os/exec"
	"runtime"
	"sync"
	"testing"
)

// fakeConsolePage stands in for the Win32 console on any platform so the code
// page lease logic can be exercised where no Windows console exists.
type fakeConsolePage struct {
	mu    sync.Mutex
	cp    uint32
	calls int
}

func (f *fakeConsolePage) current() uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cp
}

func (f *fakeConsolePage) set(cp uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cp = cp
	f.calls++
}

func TestConsoleOutputCPRestoreDecision(t *testing.T) {
	cases := []struct {
		name              string
		original, current uint32
		wantCP            uint32
		wantRestore       bool
	}{
		{"child switched original GBK to UTF-8", 936, utf8ConsoleOutputCP, 936, true},
		{"no console attached", 0, utf8ConsoleOutputCP, 0, false},
		{"already original", 936, 936, 0, false},
		{"user changed code page (chcp)", 936, 437, 0, false},
		{"original already UTF-8", utf8ConsoleOutputCP, utf8ConsoleOutputCP, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp, ok := consoleOutputCPRestore(tc.original, tc.current)
			if ok != tc.wantRestore || cp != tc.wantCP {
				t.Fatalf("consoleOutputCPRestore(%d, %d) = (%d, %v), want (%d, %v)",
					tc.original, tc.current, cp, ok, tc.wantCP, tc.wantRestore)
			}
		})
	}
}

// TestConsoleCodePageRestoredAfterChildGone pins the lease: a child switches
// the shared console to UTF-8, and once the child is gone the host puts the
// original code page back.
func TestConsoleCodePageRestoredAfterChildGone(t *testing.T) {
	page := &fakeConsolePage{cp: 936}
	state := &consoleCodePageState{page: page}
	release := state.acquire()
	page.set(utf8ConsoleOutputCP)
	release()
	if got := page.current(); got != 936 {
		t.Fatalf("console output code page after release = %d, want 936", got)
	}
	if page.calls != 2 {
		t.Fatalf("console set calls = %d, want 2 (child + restore)", page.calls)
	}
}

// TestConsoleCodePageRestoredOnlyAfterLastChild pins the overlap case: a
// fresh exec can run while a persistent shell is alive, so the restore must
// wait until no child is left on the UTF-8 code page.
func TestConsoleCodePageRestoredOnlyAfterLastChild(t *testing.T) {
	page := &fakeConsolePage{cp: 936}
	state := &consoleCodePageState{page: page}
	releaseOld := state.acquire()
	page.set(utf8ConsoleOutputCP)
	releaseNew := state.acquire()
	releaseOld()
	if got := page.current(); got != utf8ConsoleOutputCP {
		t.Fatalf("console output code page = %d after first release, want UTF-8 while a child still runs", got)
	}
	releaseNew()
	if got := page.current(); got != 936 {
		t.Fatalf("console output code page after last release = %d, want 936", got)
	}
}

// TestConsoleCodePageRestoreSkipsForeignChange pins that a code page somebody
// else set (a command running chcp) is left alone rather than overwritten
// with the pre-shell value.
func TestConsoleCodePageRestoreSkipsForeignChange(t *testing.T) {
	page := &fakeConsolePage{cp: 936}
	state := &consoleCodePageState{page: page}
	release := state.acquire()
	page.set(437)
	release()
	if got := page.current(); got != 437 {
		t.Fatalf("console output code page = %d, want the chcp value 437 kept", got)
	}
	if page.calls != 1 {
		t.Fatalf("console set calls = %d, want 1 (the restore must not run)", page.calls)
	}
}

// TestConsoleCodePageRestoreNoConsole pins the no-console case: with no
// console attached there is nothing shared to restore.
func TestConsoleCodePageRestoreNoConsole(t *testing.T) {
	page := &fakeConsolePage{cp: 0}
	state := &consoleCodePageState{page: page}
	release := state.acquire()
	page.set(utf8ConsoleOutputCP)
	release()
	if page.calls != 1 {
		t.Fatalf("console set calls = %d, want 1 (no restore without a shared console)", page.calls)
	}
}

// TestConsoleCodePageReleaseIdempotent pins that calling the release function
// twice cannot release another holder's lease.
func TestConsoleCodePageReleaseIdempotent(t *testing.T) {
	page := &fakeConsolePage{cp: 936}
	state := &consoleCodePageState{page: page}
	releaseA := state.acquire()
	releaseB := state.acquire()
	page.set(utf8ConsoleOutputCP)
	releaseA()
	releaseA()
	if state.leaseHolders() != 1 {
		t.Fatalf("holders = %d after double release of one lease, want 1", state.leaseHolders())
	}
	releaseB()
	if got := page.current(); got != 936 {
		t.Fatalf("console output code page = %d after last release, want 936", got)
	}
}

// TestPersistentShellTeardownReleasesConsoleCodePageLease drives the real
// POSIX persistent shell through start and the production teardown helper,
// pinning that the lease taken before the shell starts is handed back when
// the shell is gone. The Windows code page itself is covered by the Windows
// test (TestWindowsPersistentShellRestoresConsoleCodePage); this one pins the
// lifecycle wiring on every platform.
func TestPersistentShellTeardownReleasesConsoleCodePageLease(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell path; the Windows teardown is covered by TestWindowsPersistentShellRestoresConsoleCodePage")
	}
	before := consoleCodePages.leaseHolders()
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	if got := consoleCodePages.leaseHolders(); got != before+1 {
		t.Fatalf("lease holders = %d after start, want %d", got, before+1)
	}
	svc := &sshService{}
	svc.stopPersistentShell(sh)
	if got := consoleCodePages.leaseHolders(); got != before {
		t.Fatalf("lease holders = %d after teardown, want %d", got, before)
	}
}

// TestFreshExecReleasesConsoleCodePageLease pins that a one-shot fresh exec
// takes the lease for the duration of the child and gives it back when the
// child is gone.
func TestFreshExecReleasesConsoleCodePageLease(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell path; Windows fresh exec is covered on the Windows job")
	}
	before := consoleCodePages.leaseHolders()
	svc := &sshService{ctx: context.Background(), procs: make(map[*exec.Cmd]struct{})}
	readDone := make(chan struct{})
	exit, aborted := svc.runFresh(shellRequest{ID: 1, Cmd: "echo fresh", Fresh: true}, &jsonLineWriter{w: io.Discard}, readDone)
	if aborted {
		t.Fatal("fresh exec reported aborted")
	}
	if exit != 0 {
		t.Fatalf("fresh exec exit = %d, want 0", exit)
	}
	if got := consoleCodePages.leaseHolders(); got != before {
		t.Fatalf("lease holders = %d after fresh exec, want %d", got, before)
	}
}
