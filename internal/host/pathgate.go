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
//   - Short names (Windows, 8.3): one name has two spellings, PROGRA~1 and
//     Programs, and both name one file. Every component that exists is
//     spelled the way the filesystem spells it, so both spellings land on
//     one key.
//
// Boundary (Windows): hard links are further aliases of one file that a path
// key cannot fold — resolving them needs the file index, not the name. Two
// writers that reach one file through such aliases are not serialised by this
// gate; only the OS sharing rules are left between them.
func writeLockKey(path string) string {
	return writeLockKeyFor(path, foldPathCase)
}

// writeLockKeyFor is writeLockKey with the case rule as a parameter, so the
// per-platform behaviour can be pinned on any platform.
func writeLockKeyFor(path string, foldCase bool) string {
	// The path is resolved as written, not cleaned up front: a ".." after a
	// symlink is resolved by the filesystem after the symlink, so cleaning
	// it away first would name a different file (see resolvePathAliases).
	// The "." components, the repeated and the trailing separators are
	// handled by the resolution itself.
	key := resolvePathAliases(path)
	if foldCase {
		key = strings.ToLower(key)
	}
	return key
}

// maxSymlinkDepth bounds how many link hops the key resolution follows. A
// symlink loop makes the walk revisit the same link forever; the cap stops
// it.
const maxSymlinkDepth = 8

// resolvePathAliases resolves the symbolic links of a path.
//
// EvalSymlinks resolves the whole path when it exists, and it resolves it
// exactly the way the filesystem does. A push creates its target, so the
// target often does not exist yet and EvalSymlinks fails; then the path is
// walked component by component.
//
// The walk matters because the filesystem resolves a path in components, not
// lexically: /tmp/alias/jump/../target.bin expands alias first (its target
// is jump/../target.bin), then jump (-> real/sub), and only then the "..",
// which steps back out of real/sub to real. Cleaning the name up front
// would compute /tmp/target.bin instead of /tmp/real/target.bin - two keys
// for one file, so two write handles could reach the same file and
// interleave their bytes.
//
// A component that is not a symlink is kept as it is, including one that
// does not exist yet: the key of a file the push is about to create is the
// path as written.
func resolvePathAliases(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return resolvePathComponents(path, 0)
}

// resolvePathComponents walks a path component by component, expanding the
// symlinks it finds. It is the fallback for a path that does not exist yet,
// where EvalSymlinks cannot help.
func resolvePathComponents(path string, hops int) string {
	if hops > maxSymlinkDepth {
		// A link loop: keep the path as written rather than walking it
		// forever.
		return path
	}
	root, comps := splitPathComponents(path)
	resolved := make([]string, 0, len(comps))
	queue := comps
	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
				continue
			}
			if root != "" {
				// The filesystem clamps ".." at the root.
				continue
			}
			// A relative path cannot step above its own directory without
			// the working directory, so the ".." stays as it is.
			resolved = append(resolved, comp)
			continue
		}
		candidate := pathComponent(root, resolved, comp)
		target, err := os.Readlink(candidate)
		if err != nil {
			// Not a symlink, or not there yet: keep the name, but ask the
			// filesystem which spelling it uses for this component. On
			// Windows a name has two spellings - the 8.3 short name and the
			// long one - and the short one would give one file two keys:
			// the gate would then let two writers of it slip past each
			// other.
			if canonical, ok := canonicalComponent(candidate); ok {
				resolved = append(resolved, canonical)
				continue
			}
			resolved = append(resolved, comp)
			continue
		}
		hops++
		if hops > maxSymlinkDepth {
			return path
		}
		if filepath.IsAbs(target) {
			// An absolute target restarts the walk at its own root: the
			// drive on Windows, the filesystem root elsewhere. The volume
			// has to be kept - dropping it gives the same file two keys,
			// one per spelling of the link that led to it.
			root = absoluteRoot(target)
			resolved = resolved[:0]
		}
		// A relative target is relative to the directory that holds the
		// link, which is the resolved prefix.
		_, targetComps := splitPathComponents(target)
		queue = append(targetComps, queue...)
	}
	return joinPathComponents(root, resolved)
}

// absoluteRoot returns the root an absolute path restarts the walk at: the
// volume and its separator on Windows ("C:\"), the filesystem root
// elsewhere ("/").
func absoluteRoot(path string) string {
	if volume := filepath.VolumeName(path); volume != "" {
		return volume + string(filepath.Separator)
	}
	return string(filepath.Separator)
}

// splitPathComponents splits a path into its root and its components. The
// ".." components are kept: they are resolved against the resolved prefix,
// not lexically.
func splitPathComponents(path string) (root string, comps []string) {
	volume := filepath.VolumeName(path)
	rest := path[len(volume):]
	root = volume
	if filepath.IsAbs(path) {
		root += string(filepath.Separator)
		rest = strings.TrimPrefix(rest, string(filepath.Separator))
	}
	// The separator test runs at the rune level: casting the rune to a
	// byte first would read the low byte of a multi-byte name, and any
	// non-ASCII rune whose low byte is 0x2F (启 U+542F, 支 U+652F, 伯
	// U+4F2F, Я U+042F) would be mistaken for a separator, splitting
	// the name itself.
	return root, strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == rune(filepath.Separator) })
}

// pathComponent joins a root, its components and one more component.
func pathComponent(root string, comps []string, comp string) string {
	joined := joinPathComponents(root, comps)
	if joined == "" {
		return comp
	}
	return joined + string(filepath.Separator) + comp
}

// joinPathComponents joins a root and its components back into a path.
func joinPathComponents(root string, comps []string) string {
	if len(comps) == 0 {
		return root
	}
	joined := strings.Join(comps, string(filepath.Separator))
	if root == "" {
		return joined
	}
	return root + joined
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
