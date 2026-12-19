package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// writePaths keeps write-intent SFTP handles that target the same local path
// mutually exclusive, process-wide. Go opens files on Windows with FILE_SHARE_
// READ|FILE_SHARE_WRITE, and POSIX imposes no mandatory lock either, so two
// concurrent pushes to one path do not conflict at the OS level: each handle
// truncates the file on open and the writes interleave, leaving a mixture of
// both transfers with no error to show it. A path therefore has at most one
// write handle at a time and its final content is that handle's.
//
// Contending writers are refused at once, never queued. pkg/sftp serves every
// non-READ/WRITE packet of a connection (OPEN, CLOSE, REMOVE, STAT) on one
// sequential worker, so a write OPEN that blocked in the gate would also block
// the CLOSE that frees the slot held by another handle on the same connection:
// the two waits form a cycle no client can break. Waiting across subsystems is
// not safe either: two connections each holding one path and asking for the
// other's would wedge both the same way. So the gate is a try-lock, and a
// refused OPEN returns errPathGateBusy before any audit record or file open.
//
// The gate is process-level rather than per-connection because the same host
// can serve several SFTP subsystems (channels) that point at one file. Only
// write handles take it; read-only pulls and the destructive FileCmd
// operations are unaffected (a truncate or remove racing a live push stays a
// client-sequencing concern, as documented).
var writePaths = &pathGate{held: map[string]struct{}{}}

// errPathGateBusy refuses a write handle whose path is already being written.
// The message tells the operator what to do, because the SFTP client surfaces
// it verbatim.
var errPathGateBusy = errors.New("同一路径正在被写入，请稍后重试")

// pathGate holds the set of keys with a live write handle. There are no
// waiters: an entry exists exactly while its holder has not released it.
type pathGate struct {
	mu   sync.Mutex
	held map[string]struct{}
}

// foldPathCase reports whether the platform's paths name the same file
// regardless of case.
//
// Windows always does. macOS does by default: APFS and HFS+ volumes are
// case-insensitive unless the volume was formatted case-sensitive, so
// /srv/Data and /srv/data name one file there. Linux filesystems are
// case-sensitive, and folding case there would refuse two writers of two
// different files, so it is not folded.
var foldPathCase = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// writeLockKey canonicalises a local path for the gate. The canonical form
// folds the aliases that name one file:
//
//   - Case: see foldPathCase.
//
//   - Symbolic links: EvalSymlinks resolves the path when it exists. A push
//     creates its target, so the target often does not exist yet; then the
//     parent directory is resolved and the base name is kept, and a dangling
//     symlink is followed to the file it points at (see resolvePathAliases).
//
// Boundary (Windows): short names (8.3, e.g. PROGRA~1) and hard links are
// further aliases of one file that a path key cannot fold — resolving them
// needs the file index, not the name. Two writers that reach one file through
// such aliases are not serialised by this gate; only the OS sharing rules are
// left between them.
func writeLockKey(path string) string {
	return writeLockKeyFor(path, foldPathCase)
}

// writeLockKeyFor is writeLockKey with the case rule as a parameter, so the
// per-platform behaviour can be pinned on any platform.
func writeLockKeyFor(path string, foldCase bool) string {
	key := resolvePathAliases(filepath.Clean(path))
	if foldCase {
		key = strings.ToLower(key)
	}
	return key
}

// maxSymlinkDepth bounds how many link hops the key resolution follows. A
// symlink loop makes EvalSymlinks fail with ELOOP; the cap keeps the
// resolution from walking it forever.
const maxSymlinkDepth = 8

// resolvePathAliases resolves the symbolic links of a path.
//
// EvalSymlinks resolves the whole path when it exists. A push creates its
// target, so the target often does not exist yet and EvalSymlinks fails; then
// the parent directory is resolved and the base name is kept.
//
// The case that needs more than that is a dangling symlink: /tmp/upload.bin
// pointing at /tmp/data.bin, which the push is about to create. The link and
// its target name one file, so they have to produce one key - otherwise two
// write handles reach the same file through the two spellings and interleave
// their bytes. So when the last component is a symlink, its target is read
// and resolved instead (a relative target is relative to the link's own
// directory), recursively and with a depth cap.
func resolvePathAliases(path string) string {
	return resolvePathAliasesDepth(path, 0)
}

func resolvePathAliasesDepth(path string, depth int) string {
	if depth > maxSymlinkDepth {
		return path
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	dir, base := filepath.Split(path)
	dir = filepath.Clean(dir)
	if target, err := os.Readlink(path); err == nil {
		// The last component is a symlink whose target does not exist (or
		// cannot be resolved): follow it, so the link and the target share
		// one key.
		if !filepath.IsAbs(target) {
			target = filepath.Join(dir, target)
		}
		return resolvePathAliasesDepth(filepath.Clean(target), depth+1)
	}
	if dir == "." {
		return path
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return path
	}
	return filepath.Join(resolved, base)
}

// tryAcquire takes the write slot for key without blocking. It returns
// errPathGateBusy when another handle holds the slot; otherwise it returns the
// release function, which must be called when the handle is done with the
// file. The release is idempotent: a second call cannot free the slot after a
// later writer has taken it.
//
// The slot is also released when ctx ends. A session can die with its handle
// still open (the close path waits for the local I/O to finish, and that I/O
// can be wedged in the kernel), and a slot that only the handle's Close can
// free would then block every later writer for the life of the process. The
// session's death ends the ownership instead, which is the same trade-off the
// interrupted-transfer audit already makes: a handle whose I/O is still
// pending may then interleave with the next writer.
//
// The context holds the AfterFunc registration until the context ends or the
// registration is stopped, and the subsystem context outlives every transfer
// on its channel. The release therefore stops the registration: without that,
// one dead registration would stay on the context for every transfer the
// channel ever served.
func (g *pathGate) tryAcquire(ctx context.Context, key string) (release func(), err error) {
	g.mu.Lock()
	if _, busy := g.held[key]; busy {
		g.mu.Unlock()
		return nil, errPathGateBusy
	}
	g.held[key] = struct{}{}
	g.mu.Unlock()

	// stop is guarded by the gate's mutex: when ctx is already done,
	// context.AfterFunc runs the release on its own goroutine right away,
	// possibly before tryAcquire has stored the stopper.
	var stop func() bool
	var once sync.Once
	release = func() {
		once.Do(func() {
			g.mu.Lock()
			stopper := stop
			stop = nil
			g.mu.Unlock()
			if stopper != nil {
				// Unregister before the slot is handed back: the context
				// must not keep a callback for a slot it no longer owns.
				stopper()
			}
			g.mu.Lock()
			delete(g.held, key)
			g.mu.Unlock()
		})
	}
	if ctx != nil {
		g.mu.Lock()
		stop = context.AfterFunc(ctx, release)
		g.mu.Unlock()
	}
	return release, nil
}

// waiting reports whether key's slot is held. Tests use it to prove the map
// is reclaimed once a path is idle.
func (g *pathGate) waiting(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, held := g.held[key]; held {
		return 1
	}
	return 0
}
