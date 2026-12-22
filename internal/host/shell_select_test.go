//go:build !windows

package host

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestShellPathWhitelist pins the shell choice: a known POSIX login shell is
// kept as-is, anything else (csh/tcsh, fish, a stray path) falls back to
// /bin/sh and is reported so the user learns why.
func TestShellPathWhitelist(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell selection")
	}
	cases := []struct {
		shell    string
		want     string
		rejected string
	}{
		{"/bin/bash", "/bin/bash", ""},
		{"/usr/local/bin/zsh", "/usr/local/bin/zsh", ""},
		{"/bin/dash", "/bin/dash", ""},
		{"/bin/ksh", "/bin/ksh", ""},
		{"/bin/sh", "/bin/sh", ""},
		{"/bin/csh", "/bin/sh", "/bin/csh"},
		{"/bin/tcsh", "/bin/sh", "/bin/tcsh"},
		{"/usr/bin/fish", "/bin/sh", "/usr/bin/fish"},
		{"/opt/xonsh/bin/xonsh", "/bin/sh", "/opt/xonsh/bin/xonsh"},
		{"", "/bin/sh", ""},
	}
	for _, tc := range cases {
		t.Setenv("SHELL", tc.shell)
		got, rejected := shellPath()
		if got != tc.want || rejected != tc.rejected {
			t.Fatalf("shellPath() with SHELL=%q = (%q, %q), want (%q, %q)", tc.shell, got, rejected, tc.want, tc.rejected)
		}
		if tc.rejected == "" {
			if notice := shellFallbackNotice(); notice != "" {
				t.Fatalf("shellFallbackNotice() with SHELL=%q = %q, want empty", tc.shell, notice)
			}
			continue
		}
		if notice := shellFallbackNotice(); !strings.Contains(notice, tc.rejected) {
			t.Fatalf("shellFallbackNotice() = %q, want it to name the ignored shell %q", notice, tc.rejected)
		}
	}
}

// TestPersistentShellFallsBackFromNonPosixShell covers a user whose login
// shell is csh/tcsh or another non-POSIX shell: the fd 9 sentinel wrapper is
// sh syntax ("exec 9>&1", ">&9" names an fd only in POSIX shells), so such a
// SHELL must fall back to /bin/sh instead of wedging the first command.
func TestPersistentShellFallsBackFromNonPosixShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertions")
	}
	t.Setenv("SHELL", "/bin/csh")
	sh, err := startPersistentShell()
	if err != nil {
		t.Fatalf("startPersistentShell: %v", err)
	}
	defer killProcessTree(sh.cmd)
	defer sh.stdin.Close()

	res := runShellCommandWithin(t, sh, "fallback-uuid", 1, "echo ok", 3*time.Second)
	if res.exit != 0 || strings.TrimSpace(res.output) != "ok" {
		t.Fatalf("command under fallback shell = %+v, want ok / exit 0", res)
	}
}
