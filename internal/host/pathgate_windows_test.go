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
