//go:build windows

package host

import (
	"syscall"
)

// canonicalComponent returns the spelling the filesystem uses for one path
// component: the long name (the 8.3 short name RUNNER~1 becomes runneradmin)
// and the real case.
//
// The short name matters because one file has two spellings on Windows, and
// the gate compares keys: a file reached through the short name and through
// the long one is one file, so both spellings have to land on one key. The
// gate would otherwise let two writers of that file slip past each other.
//
// FindFirstFile reports the long name of the entry it finds, the same source
// filepath.EvalSymlinks uses for the paths that exist. It reports false when
// the component does not exist yet - a push creates its target - and then
// the name as written is kept.
func canonicalComponent(path string) (string, bool) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	var data syscall.Win32finddata
	h, err := syscall.FindFirstFile(p, &data)
	if err != nil {
		return "", false
	}
	syscall.FindClose(h)
	return syscall.UTF16ToString(data.FileName[:]), true
}
