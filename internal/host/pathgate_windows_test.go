//go:build windows

package host

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCanonicalComponentResolvesLongPaths pins J4: the Win32 lookup that
// resolves a component's long name is limited to MAX_PATH (260 characters),
// so on a deeper path it fails - and the resolution has to fall back to the
// parent directory's listing. Without the fallback the canonicalization
// stops silently on such a path, and a file with two spellings gets two
// keys again.
func TestCanonicalComponentResolvesLongPaths(t *testing.T) {
	dir := t.TempDir()
	deep := dir
	for i := 0; i < 12; i++ {
		deep = filepath.Join(deep, fmt.Sprintf("long-directory-name-%02d", i))
		if err := os.MkdirAll(deep, 0o700); err != nil {
			t.Fatalf("make fixture: %v", err)
		}
	}
	if len(deep) < 260 {
		t.Skipf("the deep path is only %d characters, MAX_PATH is 260", len(deep))
	}
	name, ok := canonicalComponent(deep)
	if !ok {
		t.Fatalf("canonicalComponent did not resolve the long path %q", deep)
	}
	if want := filepath.Base(deep); name != want {
		t.Fatalf("canonicalComponent(%q) = %q, want %q", deep, name, want)
	}
	// The key of the deep path still folds the short names of the shallow
	// components: the temporary directory's own name has one.
	if key := writeLockKey(deep); strings.Contains(key, "~") {
		t.Fatalf("the key of the long path kept a short name: %q", key)
	}
}

// TestCanonicalComponentKeepsWildcardComponents pins J5 and K5: FindFirstFile
// takes a pattern, and Win32 treats '"' (DOS_DOT), "<" (DOS_STAR) and ">"
// (DOS_QM) as pattern characters besides "*" and "?" ([MS-FSA] 2.1.4.4), so a
// component that holds any of them matches some other file and the lookup
// would report that file's name - the key of one path would then be the key
// of another. Such a component is left as it is.
func TestCanonicalComponentKeepsWildcardComponents(t *testing.T) {
	dir := t.TempDir()
	// The file the pattern characters would match.
	target := filepath.Join(dir, "a.bin")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	// "*" and "?" are the documented wildcards; '"', "<" and ">" are the DOS
	// pattern characters of the same lookup (the match itself is inferred
	// from [MS-FSA], not reproducible deterministically here - only the
	// contract that these characters are never treated as a pattern is).
	for _, component := range []string{"*.bin", "a?.bin", "a\"bin", "a<bin", "a>bin"} {
		path := filepath.Join(dir, component)
		if name, ok := canonicalComponent(path); ok {
			t.Errorf("canonicalComponent(%q) = %q, want the component left alone", path, name)
		}
	}
	// The key of the pattern must not be the key of the file it matches.
	pattern := filepath.Join(dir, "*.bin")
	if patternKey, targetKey := writeLockKey(pattern), writeLockKey(target); patternKey == targetKey {
		t.Fatalf("the key of the pattern %q is the key of %q (%q)", pattern, target, patternKey)
	}
}
