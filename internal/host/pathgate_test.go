package host

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPathGateSerializesSameKey(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}

	rel1, err := g.tryAcquire(context.Background(), "k")
	if err != nil {
		t.Fatalf("first tryAcquire: %v", err)
	}
	if got := g.waiting("k"); got != 1 {
		t.Fatalf("waiting = %d while held, want 1", got)
	}

	rel1()
	if got := g.waiting("k"); got != 0 {
		t.Fatalf("waiting = %d after release, want 0", got)
	}
	// A fresh acquire after release must succeed.
	rel2, err := g.tryAcquire(context.Background(), "k")
	if err != nil {
		t.Fatalf("second tryAcquire after release: %v", err)
	}
	rel2()
	if got := g.waiting("k"); got != 0 {
		t.Fatalf("waiting = %d after second release, want 0", got)
	}
}

// TestPathGateDifferentKeysDoNotBlock pins that unrelated paths are
// independent: a held slot for one key never stops another key.
func TestPathGateDifferentKeysDoNotBlock(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	relA, err := g.tryAcquire(context.Background(), "a")
	if err != nil {
		t.Fatalf("acquire a: %v", err)
	}
	defer relA()
	relB, err := g.tryAcquire(context.Background(), "b")
	if err != nil {
		t.Fatalf("acquire b while a held: %v", err)
	}
	relB()
}

// TestPathGateContendedAcquireIsRefused pins the F1 semantics: a contended
// acquire fails immediately with errPathGateBusy and registers nothing, and
// the slot becomes available again only once the holder releases it.
func TestPathGateContendedAcquireIsRefused(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	rel1, err := g.tryAcquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("first tryAcquire: %v", err)
	}
	if _, err := g.tryAcquire(context.Background(), "p"); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("contended tryAcquire = %v, want errPathGateBusy", err)
	}
	if !strings.Contains(errPathGateBusy.Error(), "同一路径正在被写入") {
		t.Fatalf("errPathGateBusy text = %q, want an operator-readable message", errPathGateBusy)
	}
	if got := g.waiting("p"); got != 1 {
		t.Fatalf("waiting = %d after a refused acquire, want just the holder (1)", got)
	}
	rel1()
	rel2, err := g.tryAcquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("tryAcquire after release: %v", err)
	}
	rel2()
	if got := g.waiting("p"); got != 0 {
		t.Fatalf("waiting = %d after release, want 0", got)
	}
}

// TestPathGateReleaseIsIdempotent pins the safety net replacing the old
// double-release panic: calling the release of a finished handle a second time
// must not free the slot a later writer has taken in the meantime.
func TestPathGateReleaseIsIdempotent(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	rel1, err := g.tryAcquire(context.Background(), "q")
	if err != nil {
		t.Fatalf("first tryAcquire: %v", err)
	}
	rel1()
	rel2, err := g.tryAcquire(context.Background(), "q")
	if err != nil {
		t.Fatalf("second tryAcquire: %v", err)
	}
	rel1() // stale second release of the first handle
	if got := g.waiting("q"); got != 1 {
		t.Fatalf("waiting = %d after a stale duplicate release, want the new holder to still own the slot", got)
	}
	if _, err := g.tryAcquire(context.Background(), "q"); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("tryAcquire while new holder lives = %v, want errPathGateBusy", err)
	}
	rel2()
}

// TestPathGateSlotIsFreedWhenSessionDies pins F7: a session that dies with its
// handle still open must not hold the path's write slot for the life of the
// process. The slot is handed back with the session, so another session can
// write the same path at once instead of waiting for a timeout that never
// comes. The price is the documented one: the dead session's handle may still
// be writing, so its bytes can interleave with the new writer's.
func TestPathGateSlotIsFreedWhenSessionDies(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	ctx, cancel := context.WithCancel(context.Background())
	release, err := g.tryAcquire(ctx, "p")
	if err != nil {
		t.Fatalf("tryAcquire: %v", err)
	}
	if got := g.waiting("p"); got != 1 {
		t.Fatalf("waiting = %d while held, want 1", got)
	}
	if _, err := g.tryAcquire(context.Background(), "p"); !errors.Is(err, errPathGateBusy) {
		t.Fatalf("second tryAcquire = %v, want errPathGateBusy", err)
	}

	cancel()
	// The release runs on the context's cancellation; wait for it instead of
	// assuming it already ran.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && g.waiting("p") != 0 {
		time.Sleep(time.Millisecond)
	}
	if got := g.waiting("p"); got != 0 {
		t.Fatalf("waiting = %d after the session died, want the slot back", got)
	}
	release() // the handle's own close after the session died: must not panic
	other, err := g.tryAcquire(context.Background(), "p")
	if err != nil {
		t.Fatalf("tryAcquire after the session died: %v", err)
	}
	other()
}

// TestPathGateNeverAdmitsTwoHolders runs many contending acquires on one key
// and asserts at most one holder is ever inside the critical section.
func TestPathGateNeverAdmitsTwoHolders(t *testing.T) {
	g := &pathGate{held: map[string]struct{}{}}
	const workers = 16
	var holders, maxHolders, refusals atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				rel, err := g.tryAcquire(context.Background(), "hot")
				if errors.Is(err, errPathGateBusy) {
					refusals.Add(1)
					j--
					continue
				}
				if err != nil {
					t.Errorf("tryAcquire: %v", err)
					return
				}
				n := holders.Add(1)
				for {
					cur := maxHolders.Load()
					if n <= cur || maxHolders.CompareAndSwap(cur, n) {
						break
					}
				}
				holders.Add(-1)
				rel()
			}
		}()
	}
	wg.Wait()
	if got := maxHolders.Load(); got > 1 {
		t.Fatalf("max concurrent holders = %d, want <= 1", got)
	}
	if got := g.waiting("hot"); got != 0 {
		t.Fatalf("waiting = %d after all released, want 0", got)
	}
}

func TestWriteLockKeyCanonicalizesPaths(t *testing.T) {
	// The key is a native path, so the expectations follow the platform's
	// separator and case rules: Clean folds "..", the trailing separator and
	// the separator style, and Windows folds case as well.
	sep := string(filepath.Separator)
	clean := sep + "srv" + sep + "b.tar"
	messy := sep + "srv" + sep + "a" + sep + ".." + sep + "b.tar"
	want := filepath.Clean(messy)
	if runtime.GOOS == "windows" {
		want = strings.ToLower(want)
	}
	if got := writeLockKey(messy); got != want {
		t.Fatalf("writeLockKey(%q) = %q, want the cleaned path %q", messy, got, want)
	}
	if got := writeLockKey(clean + sep); got != writeLockKey(clean) {
		t.Fatalf("writeLockKey with a trailing separator = %q, want %q", got, writeLockKey(clean))
	}
	if runtime.GOOS == "windows" {
		if got := writeLockKey(strings.ToUpper(clean)); got != writeLockKey(clean) {
			t.Fatalf("writeLockKey(upper case) = %q, want %q", got, writeLockKey(clean))
		}
	}
}
