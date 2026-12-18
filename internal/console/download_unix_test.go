//go:build !windows

package console

import (
	"os"
	"testing"
)

// makeUnreadable drops the POSIX read bit so the download scan's open or read
// fails, the POSIX fixture for an unreadable file.
func makeUnreadable(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })
}
