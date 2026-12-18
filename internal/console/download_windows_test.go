//go:build windows

package console

import (
	"syscall"
	"testing"
)

// makeUnreadable holds path open without sharing, so every other open is
// refused with a sharing violation. POSIX mode bits do not gate reads on
// Windows; a file another process holds exclusively is the Windows form of an
// unreadable file. The cleanup closes the handle before TempDir removes the
// file.
func makeUnreadable(t *testing.T, path string) {
	t.Helper()
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("utf16 path: %v", err)
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("open exclusive: %v", err)
	}
	t.Cleanup(func() { _ = syscall.CloseHandle(h) })
}
