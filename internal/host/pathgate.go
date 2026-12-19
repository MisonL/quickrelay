package host

import (
	"context"
	"errors"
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

// writeLockKey canonicalises a local path for the gate. Windows paths are
// case-insensitive, so \\srv\A and \\srv\a must share one slot; Clean folds
// separators and trailing slashes that spell the same file.
func writeLockKey(path string) string {
	key := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key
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
func (g *pathGate) tryAcquire(ctx context.Context, key string) (release func(), err error) {
	g.mu.Lock()
	if _, busy := g.held[key]; busy {
		g.mu.Unlock()
		return nil, errPathGateBusy
	}
	g.held[key] = struct{}{}
	g.mu.Unlock()

	var once sync.Once
	release = func() {
		once.Do(func() {
			g.mu.Lock()
			delete(g.held, key)
			g.mu.Unlock()
		})
	}
	if ctx != nil {
		context.AfterFunc(ctx, release)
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
