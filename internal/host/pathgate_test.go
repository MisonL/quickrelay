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
	g := &pathGate{slots: map[string]*pathSlot{}}
	ctx := context.Background()

	rel1, err := g.acquire(ctx, "k")
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	g.mu.Lock()
	slot := g.slots["k"]
	g.mu.Unlock()
	if slot == nil {
		t.Fatal("acquire did not register a slot")
	}
	if n := len(slot.token); n != 0 {
		t.Fatalf("slot token length = %d while held, want 0", n)
	}
	if got := g.waiting("k"); got != 1 {
		t.Fatalf("waiting = %d while held, want 1", got)
	}

	rel1()
	if n := len(slot.token); n != 1 {
		t.Fatalf("slot token length = %d after release, want 1", n)
	}
	if got := g.waiting("k"); got != 0 {
		t.Fatalf("waiting = %d after release, want 0", got)
	}
	if g.slots["k"] != nil {
		t.Fatal("released slot was not reclaimed from the map")
	}
	// A fresh acquire after release must succeed without blocking.
	rel2, err := g.acquire(ctx, "k")
	if err != nil {
		t.Fatalf("second acquire after release: %v", err)
	}
	rel2()
}

// TestPathGateDifferentKeysDoNotBlock pins that unrelated paths are
// independent: a held slot for one key never stops another key.
func TestPathGateDifferentKeysDoNotBlock(t *testing.T) {
	g := &pathGate{slots: map[string]*pathSlot{}}
	relA, err := g.acquire(context.Background(), "a")
	if err != nil {
		t.Fatalf("acquire a: %v", err)
	}
	defer relA()
	relB, err := g.acquire(context.Background(), "b")
	if err != nil {
		t.Fatalf("acquire b while a held: %v", err)
	}
	relB()
}

// TestPathGateWaiterGetsSlotOnRelease pins the handoff: a blocked waiter
// receives the slot once the holder releases it.
func TestPathGateWaiterGetsSlotOnRelease(t *testing.T) {
	g := &pathGate{slots: map[string]*pathSlot{}}
	ctx := context.Background()
	rel1, err := g.acquire(ctx, "p")
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	waiterDone := make(chan func(), 1)
	go func() {
		rel, err := g.acquire(ctx, "p")
		if err != nil {
			t.Errorf("waiter acquire: %v", err)
			return
		}
		waiterDone <- rel
	}()
	// Wait until the waiter is registered (an observable state, not a
	// duration verdict), then prove it is parked rather than holding the slot.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && g.waiting("p") < 2 {
		time.Sleep(time.Millisecond)
	}
	if g.waiting("p") < 2 {
		t.Fatal("waiter never registered on the slot")
	}
	if n := len(g.slots["p"].token); n != 0 {
		t.Fatalf("slot token length = %d with one holder and one waiter, want 0", n)
	}
	rel1()
	select {
	case rel2 := <-waiterDone:
		rel2()
	case <-time.After(5 * time.Second):
		t.Fatal("waiter did not receive the slot after release")
	}
	if got := g.waiting("p"); got != 0 {
		t.Fatalf("waiting = %d after both released, want 0", got)
	}
}

// TestPathGateCanceledAcquireLeavesNoSlot pins that a canceled context never
// takes or leaks the slot.
func TestPathGateCanceledAcquireLeavesNoSlot(t *testing.T) {
	g := &pathGate{slots: map[string]*pathSlot{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.acquire(ctx, "gone"); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire with canceled ctx = %v, want context.Canceled", err)
	}
	if g.waiting("gone") != 0 || g.slots["gone"] != nil {
		t.Fatal("canceled acquire left a slot behind")
	}
}

// TestPathGateNeverAdmitsTwoHolders runs many contending acquires on one key
// and asserts at most one holder is ever inside the critical section.
func TestPathGateNeverAdmitsTwoHolders(t *testing.T) {
	g := &pathGate{slots: map[string]*pathSlot{}}
	const workers = 16
	var holders, maxHolders atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				rel, err := g.acquire(context.Background(), "hot")
				if err != nil {
					t.Errorf("acquire: %v", err)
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
