//go:build linux

package host

import (
	"syscall"
	"testing"
)

// TestElevatedChildArmsParentDeathSignal is a static attribute assertion, not a
// live sudo run: the test environment has no sudo policy, no tty and no root to
// hand off to, so what can be pinned here is that the relaunch carries the
// attribute at all.
//
// What it does not claim: that the signal reaches the elevated host. It reaches
// the sudo process (the direct child), which is still worth killing - an orphaned
// sudo is residue too - but sudo's monitor keeps living when sudo is killed, so
// the elevated host stays unreparented and only LauncherGuard's watch takes it
// out. docs/known-limitations.md spells the two mechanisms apart.
func TestElevatedChildArmsParentDeathSignal(t *testing.T) {
	attr := elevateProcAttr()
	if attr == nil {
		t.Fatal("elevateProcAttr() = nil, want attributes for the sudo child")
	}
	if attr.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("sudo child Pdeathsig = %v, want SIGKILL: killing the outer host would otherwise leave sudo running", attr.Pdeathsig)
	}
	// Setpgid would move the sudo password prompt out of the terminal's
	// foreground process group; the elevation path needs the terminal as-is, so
	// the parent-death arm must be the only thing set here.
	if attr.Setpgid {
		t.Fatal("sudo child carries Setpgid: the prompt must stay in the terminal's foreground group")
	}
}
