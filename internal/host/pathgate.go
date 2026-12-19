package host

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// writePaths serialises write-intent SFTP handles that target the same local
// path, process-wide. Go opens files on Windows with FILE_SHARE_READ|
// FILE_SHARE_WRITE, and POSIX imposes no mandatory lock either, so two
// concurrent pushes to one path do not conflict at the OS level: each handle
// truncates the file on open and the writes interleave, leaving a mixture of
// both transfers with no error to show it. The gate makes the second writer
// wait until the first handle closes, so a path is written by one transfer at
// a time and its final content is that transfer's.
//
// The gate is process-level rather than per-connection because the same host
// can serve several SFTP subsystems (channels) that point at one file. Only
// write handles take it; read-only pulls and the destructive FileCmd
// operations are unaffected (a truncate or remove racing a live push stays a
// client-sequencing concern, as documented).
var writePaths = &pathGate{slots: map[string]*pathSlot{}}

// pathGate maps a canonical path to a held-or-waitable slot.
type pathGate struct {
	mu    sync.Mutex
	slots map[string]*pathSlot
}

// pathSlot is one path's token channel plus the number of transfers that hold
// or are waiting for it. The token lives in the channel while the path is
// free; refs keeps the map entry alive only as long as someone cares about it.
type pathSlot struct {
	token chan struct{}
	refs  int
}

// writeLockKey canonicalises a local path for the gate. Windows paths are
// case-insensitive, so \\\\srv\\A and \\\\srv\\a must share one slot; Clean
// folds separators and trailing slashes that spell the same file.
func writeLockKey(path string) string {
	key := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key
}

// acquire takes the write slot for key, blocking until the previous writer
// releases it or ctx ends. The returned release function must be called exactly
// once when the handle is done with the file. A cancelled wait never leaves the
// slot held: the token stays in the channel for the next writer.
func (g *pathGate) acquire(ctx context.Context, key string) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	slot := g.slots[key]
	if slot == nil {
		slot = &pathSlot{token: make(chan struct{}, 1)}
		slot.token <- struct{}{}
		g.slots[key] = slot
	}
	slot.refs++
	g.mu.Unlock()

	select {
	case <-slot.token:
		return func() { g.release(key, slot) }, nil
	case <-ctx.Done():
		// The token was not taken (the channel arm did not fire), so the path
		// stays available; only this waiter's registration goes away.
		g.abandon(key, slot)
		return nil, ctx.Err()
	}
}

// release hands the token back and drops the slot when nobody holds or waits
// on it any more.
func (g *pathGate) release(key string, slot *pathSlot) {
	select {
	case slot.token <- struct{}{}:
	default:
		// Already released twice: a programming error, and silently re-adding a
		// token would let two writers hold one path. Panic is the loud option
		// the rest of the audit code uses for protocol violations.
		panic("host: double release of a path write slot")
	}
	g.mu.Lock()
	slot.refs--
	if slot.refs == 0 && g.slots[key] == slot {
		delete(g.slots, key)
	}
	g.mu.Unlock()
}

// abandon drops one waiter's registration without touching the token.
func (g *pathGate) abandon(key string, slot *pathSlot) {
	g.mu.Lock()
	slot.refs--
	if slot.refs == 0 && g.slots[key] == slot {
		delete(g.slots, key)
	}
	g.mu.Unlock()
}

// waiting reports how many transfers hold or wait for key's slot. Tests use it
// to prove the map is reclaimed once a path is idle.
func (g *pathGate) waiting(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if slot := g.slots[key]; slot != nil {
		return slot.refs
	}
	return 0
}
