//go:build !windows

package host

import (
	"context"
	"os"
	"os/exec"
	"runtime/debug"
	"testing"
	"time"
)

// openFDCount counts the descriptors this process holds open, or -1 when the
// platform exposes no descriptor directory. Listing the directory opens one
// descriptor itself, which is present in every sample and cancels out.
func openFDCount(t *testing.T) int {
	t.Helper()
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		if entries, err := os.ReadDir(dir); err == nil {
			return len(entries)
		}
	}
	return -1
}

// TestInterruptedShellReleasesPipeDescriptors pins that the interrupt path
// releases the shell's pipes. killProcessTree only signals the tree, so the
// parent's ends of the stdin/stdout/stderr pipes stay open until
// exec.Cmd.Wait (or the garbage collector finalising the os.File values)
// closes them: with the collector switched off, a run of interrupted shells
// grows the descriptor table by three per shell unless the teardown reaps.
func TestInterruptedShellReleasesPipeDescriptors(t *testing.T) {
	first := openFDCount(t)
	if first < 0 {
		t.Skip("no descriptor directory (/proc/self/fd or /dev/fd) available")
	}
	restore := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(restore)
	// One command per cycle, plus a warm-up cycle whose cold-start descriptors
	// (shell init, lazy runtime allocations) are not a leak.
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	interruptShellCycle(t, sh)
	before := openFDCount(t)

	for i := 0; i < 25; i++ {
		sh, err := startPersistentShell()
		if err != nil {
			t.Fatalf("startPersistentShell: %v", err)
		}
		interruptShellCycle(t, sh)
	}

	after := openFDCount(t)
	if growth := after - before; growth > 2 {
		t.Fatalf("interrupted shells grew the descriptor table by %d (before %d, after %d); the shell pipes are not released", growth, before, after)
	}
}

// interruptShellCycle runs one command in the shell, closes the channel while
// it is still running (the agent Ctrl-C path), and tears the shell down the
// way the session loop does.
func interruptShellCycle(t *testing.T, sh *persistentShell) {
	t.Helper()
	ctx := context.Background()
	svc := &sshService{ctx: ctx, uuid: "fdleak", procs: make(map[*exec.Cmd]struct{})}
	sh.stdoutLines = startLinePump(sh.stdout)
	sh.stderrLines = startLinePump(sh.stderr)
	enc := &jsonLineWriter{w: discardWriter{}}
	readDone := make(chan struct{})
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		svc.runPersistent(shellRequest{ID: 1, Cmd: "sleep 30"}, sh, enc, readDone)
	}()
	close(readDone)
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("runPersistent did not return after the channel closed")
	}
	svc.retirePersistentShell(sh)
}

// discardWriter swallows the JSON responses of an interrupted command.
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
