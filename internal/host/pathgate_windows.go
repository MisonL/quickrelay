//go:build windows

package host

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// canonicalComponent returns the spelling the filesystem uses for one path
// component: the long name (the 8.3 short name RUNNER~1 becomes runneradmin)
// and the real case.
//
// The short name matters because one file has two spellings on Windows, and
// the gate compares keys: a file reached through the short name and through
// the long one is one file, so both spellings have to land on one key.
//
// A component whose name holds a wildcard is left alone: FindFirstFile takes
// a pattern, so the lookup would match some other file and report that
// file's name - the key of one path would then be the key of another path.
//
// The lookup is a FindFirstFile, which reports the long name of the entry it
// finds - the same source filepath.EvalSymlinks uses for the paths that
// exist. It reports false when the component does not exist yet (a push
// creates its target) and then the name as written is kept.
//
// The Win32 call is limited to MAX_PATH (260 characters), so it fails on a
// deeper path - and the "\\?\" prefix that lifts the limit turns off the
// short-name expansion, so it cannot be used for this lookup. A path that
// long is therefore resolved by listing the parent directory (os.ReadDir
// applies the prefix itself).
// canonicalComponent returns the spelling the file system uses for one path
// component, so the two spellings of a name (8.3 short name, case) fold into
// one key.
//
// The lookup goes through FindFirstFile, which takes a pattern: besides "*"
// and "?" Win32 treats '"' (DOS_DOT), "<" (DOS_STAR) and ">" (DOS_QM) as
// pattern characters ([MS-FSA] 2.1.4.4), so a component that holds any of
// them could match some other file and the key would land on that file. Such
// a component is left alone instead.
func canonicalComponent(path string) (string, bool) {
	if strings.ContainsAny(pathBase(path), "*?\"<>") {
		return "", false
	}
	if name, ok := findFirstFileName(path); ok {
		return name, true
	}
	if !isLongPath(path) {
		return "", false
	}
	return readDirEntryName(path)
}

// findFirstFileName returns the long name of the entry the path names.
func findFirstFileName(path string) (string, bool) {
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

// readDirEntryName returns the on-disk name of the last component of path by
// listing its parent directory. Windows matches names case-insensitively, so
// the comparison is too.
// readDirEntryName is the fallback for a path too long for FindFirstFile:
// it lists the parent directory (os.ReadDir adds the \\?\ prefix itself) and
// matches the base name case-insensitively. A listing only carries the long
// names, so an 8.3 short-name spelling on such a deep path is not folded into
// the long name - the README lists that boundary. Resolving it would need the
// short name of each entry, which only FindFirstFile on that very path gives
// (and that is what just failed), so the fallback stays name-based.
func readDirEntryName(path string) (string, bool) {
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Name(), base) {
			return entry.Name(), true
		}
	}
	return "", false
}

// isLongPath reports whether the path is long enough that the Win32 file
// APIs need the long-path prefix to accept it. The threshold is the one Go
// uses for the same decision (a path that grows past it cannot be handed to
// an API without the prefix).
func isLongPath(path string) bool {
	return len(path) >= 248
}

// pathBase returns the last component of the path.
func pathBase(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		return path[i+1:]
	}
	return path
}
