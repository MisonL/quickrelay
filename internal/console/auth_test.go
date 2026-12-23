package console

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/testproc"
)

// TestSecureCookieForNormalizesExternalURL pins the URL handling behind the
// Secure attribute: whitespace and scheme case must not change the decision,
// an explicit http scheme disables Secure, and anything unknown stays secure
// (fail-safe; cmd/server rejects those schemes at startup anyway).
func TestSecureCookieForNormalizesExternalURL(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"https://relay.example.com", true},
		{"HTTPS://Relay.Example.com", true},
		{"  https://relay.example.com  ", true},
		{"http://192.0.2.10:8080", false},
		{"HTTP://192.0.2.10:8080", false},
		{"  http://relay.internal  ", false},
		{"ftp://relay.example.com", true},
		{"relay.example.com", true},
		{"", true},
		{"%", true},
	}
	for _, tc := range cases {
		if got := secureCookieFor(tc.in); got != tc.want {
			t.Errorf("secureCookieFor(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestLoginWorkFactorAndInflightBudget pins the hash work area and cost
// parameters: 32 MiB per Argon2id verification with at most two in flight
// bounds hash state at 64 MiB. That is not the process peak; the capacity
// test below measures the heap while concurrent logins run.
func TestLoginWorkFactorAndInflightBudget(t *testing.T) {
	hash := hashPassword("synthetic-credential")
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=32768,t=2,p=4$") {
		t.Fatalf("hash parameters = %q, want m=32768,t=2,p=4", strings.SplitN(hash, "$", 3)[2])
	}
	if argon2MemoryKiB*1024 != 32<<20 {
		t.Fatalf("argon2 memory = %d KiB, want 32 MiB", argon2MemoryKiB)
	}
	if defaultMaxInflight != 2 {
		t.Fatalf("default in-flight budget = %d, want 2", defaultMaxInflight)
	}
	if workArea := int64(argon2MemoryKiB) * 1024 * defaultMaxInflight; workArea > 64<<20 {
		t.Fatalf("in-flight hash work area = %d bytes, want at most 64 MiB", workArea)
	}

	state := newAuthState(AuthConfig{Password: "synthetic-credential"})
	if cap(state.inflight) != defaultMaxInflight {
		t.Fatalf("in-flight channel capacity = %d, want %d", cap(state.inflight), defaultMaxInflight)
	}
	if !state.acquire() || !state.acquire() {
		t.Fatal("the first two verifications must fit the budget")
	}
	if state.acquire() {
		t.Fatal("a third verification entered past the two-slot budget")
	}
	state.release()
	state.release()

	if !verifyPassword("synthetic-credential", hash) {
		t.Fatal("verifyPassword rejected the matching credential")
	}
	if verifyPassword("wrong", hash) {
		t.Fatal("verifyPassword accepted a wrong credential")
	}
}

// TestVerifyPasswordRejectsForeignParams makes sure an encoded hash carrying
// a different m/t/p is refused before Argon2id runs, so the work-area bound
// cannot be bypassed by a hash with older or foreign parameters.
func TestVerifyPasswordRejectsForeignParams(t *testing.T) {
	hash := hashPassword("synthetic-credential")
	cases := []struct {
		name string
		old  string
		repl string
	}{
		{"memory", "m=32768", "m=65536"},
		{"time", "t=2", "t=1"},
		{"threads", "p=4", "p=1"},
	}
	for _, tc := range cases {
		bad := strings.Replace(hash, tc.old, tc.repl, 1)
		if bad == hash {
			t.Fatalf("%s: test did not change the encoded hash", tc.name)
		}
		if verifyPassword("synthetic-credential", bad) {
			t.Fatalf("%s: verifyPassword accepted foreign parameters", tc.name)
		}
	}
}

const capacityChildEnv = "QR_LOGIN_CAPACITY_CHILD"

// TestLoginCapacityPeak runs the capacity child in its own process and checks
// two things at once: no more than defaultMaxInflight hashes run together,
// and the in-use heap delta stays within the two-slot work area. Reverting
// argon2MemoryKiB to 64 MiB makes the delta about 128 MiB; dropping the
// in-flight cap lets 20 verifications run together (about 640 MiB) and also
// breaks the concurrency assertion.
func TestLoginCapacityPeak(t *testing.T) {
	if os.Getenv(capacityChildEnv) == "1" {
		t.Skip("child process runs TestLoginCapacityChild")
	}
	// The old code had a 30s context but no cmd.Cancel tree kill and no
	// WaitDelay: the Go semantics are that Wait keeps draining the
	// stdout/stderr pipes after the ctx kills the child, so any grandchild
	// that inherits them (a leaked helper, a stuck shell) held the wait open
	// forever despite the "30s" budget (item 202, mirroring #39 in
	// internal/host).
	//
	// capacityChildBudget bounds the whole child test binary run: measured
	// 1.56s end to end under extreme ambient load (load average ~690, 16-core
	// host; the child runs 20 Argon2id verifications, two in flight). The CI
	// matrix has 2-4 core runners where the same work costs a few hundred ms
	// per verification (see BenchmarkPasswordVerify), so the slowest plausible
	// child is around 20-30s; 45s sits near 30x the measured worst and still
	// fails a wedged child - with its process tree - inside one case.
	const capacityChildBudget = 45 * time.Second
	res := testproc.Run(t, testproc.Options{
		Budget: capacityChildBudget,
		Env:    append(os.Environ(), capacityChildEnv+"=1"),
	}, os.Args[0], "-test.run=^TestLoginCapacityChild$", "-test.count=1")
	if res.Err != nil {
		t.Fatalf("capacity child failed: %v\n%s", res.Err, res.Combined())
	}
	out := res.Combined()
	var baseline, peak uint64
	var maxConcurrent int32
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "QR_CAPACITY ") {
			continue
		}
		if _, err := fmt.Sscanf(line, "QR_CAPACITY baseline=%d peak=%d max=%d", &baseline, &peak, &maxConcurrent); err != nil {
			t.Fatalf("parse capacity line %q: %v", line, err)
		}
		found = true
	}
	if !found {
		t.Fatalf("capacity child produced no measurement:\n%s", out)
	}
	if maxConcurrent != defaultMaxInflight {
		t.Fatalf("max concurrent verifications = %d, want %d", maxConcurrent, defaultMaxInflight)
	}
	var delta uint64
	if peak > baseline {
		delta = peak - baseline
	}
	if delta > 100<<20 {
		t.Fatalf("heap in-use delta = %d MiB, want at most 100 MiB for two 32 MiB work areas", delta>>20)
	}
}

// TestLoginCapacityChild is the subprocess side of TestLoginCapacityPeak. It
// drives 20 concurrent login attempts through the same acquire/verify/release
// path the HTTP handler uses and reports the heap high-water mark.
func TestLoginCapacityChild(t *testing.T) {
	if os.Getenv(capacityChildEnv) != "1" {
		t.Skip("only run by TestLoginCapacityPeak")
	}
	hash := hashPassword("capacity-credential")
	state := newAuthState(AuthConfig{
		Password: "capacity-credential",
		Verify: func(password string) bool {
			return verifyPassword(password, hash)
		},
	})

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	peak := base.HeapInuse
	stop := make(chan struct{})
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak {
					peak = m.HeapInuse
				}
			}
		}
	}()

	const attempts = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	var current, maxConcurrent int32
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if !state.acquire() {
				return
			}
			cur := atomic.AddInt32(&current, 1)
			for {
				old := atomic.LoadInt32(&maxConcurrent)
				if cur <= old || atomic.CompareAndSwapInt32(&maxConcurrent, old, cur) {
					break
				}
			}
			_ = state.verify("capacity-credential")
			atomic.AddInt32(&current, -1)
			state.release()
		}()
	}
	close(start)
	wg.Wait()
	close(stop)
	<-samplerDone
	fmt.Printf("QR_CAPACITY baseline=%d peak=%d max=%d\n", base.HeapInuse, peak, maxConcurrent)
}

// BenchmarkPasswordVerify reports the single-login cost on the host running
// the suite. The task budget is under 500 ms; this is a measurement, not a
// pass/fail threshold.
func BenchmarkPasswordVerify(b *testing.B) {
	hash := hashPassword("benchmark-credential")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !verifyPassword("benchmark-credential", hash) {
			b.Fatal("verifyPassword rejected the matching credential")
		}
	}
}

// TestSourceLockoutEscalatesAcrossRounds pins the per-source backoff: after a
// lockout elapses the source gets a fresh attempt window, but the failure
// history is kept, so a source that keeps failing is locked longer each round
// (doubling up to BackoffMax) instead of dropping back to the base delay.
func TestSourceLockoutEscalatesAcrossRounds(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := newLoginGuard(AuthConfig{
		MaxSourceFailures: 3,
		MaxGlobalFailures: 100000,
		BackoffBase:       time.Second,
		BackoffMax:        8 * time.Second,
		Now:               func() time.Time { return now },
	})
	const key = "192.0.2.10"

	sourceUntil := func() time.Time {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.source[key].until
	}

	rounds := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}
	for round, wantLock := range rounds {
		// Every round starts with the full attempt budget again.
		for attempt := 0; attempt < 3; attempt++ {
			if !g.allowed(key) {
				t.Fatalf("round %d attempt %d: source locked before the budget ran out", round+1, attempt+1)
			}
			g.failure(key)
		}
		if g.allowed(key) {
			t.Fatalf("round %d: source accepted a login after a full failure budget", round+1)
		}
		until := sourceUntil()
		if got := until.Sub(now); got != wantLock {
			t.Fatalf("round %d lockout = %s, want %s", round+1, got, wantLock)
		}
		// Still locked one tick before the lockout ends.
		now = until.Add(-time.Millisecond)
		if g.allowed(key) {
			t.Fatalf("round %d: source unlocked before its lockout ended", round+1)
		}
		now = until
	}
}

// TestSourceBudgetDoesNotLeakIntoNextRound checks the other half of the window
// reset: a single failure after a lockout expires must not lock the source
// again on its own.
func TestSourceBudgetDoesNotLeakIntoNextRound(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := newLoginGuard(AuthConfig{
		MaxSourceFailures: 2,
		MaxGlobalFailures: 100000,
		BackoffBase:       time.Second,
		BackoffMax:        8 * time.Second,
		Now:               func() time.Time { return now },
	})
	const key = "192.0.2.20"
	g.failure(key)
	g.failure(key)
	g.mu.Lock()
	until := g.source[key].until
	g.mu.Unlock()
	now = until
	if !g.allowed(key) {
		t.Fatal("source still locked at the end of its lockout")
	}
	g.failure(key)
	if !g.allowed(key) {
		t.Fatal("one failure after the window reset locked the source again")
	}
}

// TestLoginGuardSourceTableIsBounded pins the memory bound on the per-source
// failure table: a stream of one-off source addresses cannot grow it past
// maxGuardSources, and the least recently seen source is the one evicted.
func TestLoginGuardSourceTableIsBounded(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := newLoginGuard(AuthConfig{
		MaxSourceFailures: 1000,
		MaxGlobalFailures: 1000000,
		Now:               func() time.Time { return now },
	})
	keys := make([]string, 0, maxGuardSources+64)
	for i := 0; i < maxGuardSources+64; i++ {
		key := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		now = now.Add(time.Millisecond)
		keys = append(keys, key)
		g.failure(key)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.source) > maxGuardSources {
		t.Fatalf("source table = %d entries, want at most %d", len(g.source), maxGuardSources)
	}
	if _, ok := g.source[keys[0]]; ok {
		t.Fatal("the least recently seen source survived the eviction")
	}
	if _, ok := g.source[keys[len(keys)-1]]; !ok {
		t.Fatal("the newest source was not tracked")
	}
}

// TestLoginGuardReapsIdleSources pins the time half of the bound: a source
// whose lockout is over and that has not failed again is forgotten after the
// idle window, while a source still serving a lockout is kept past it.
func TestLoginGuardReapsIdleSources(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := newLoginGuard(AuthConfig{
		MaxSourceFailures: 1,
		MaxGlobalFailures: 1000000,
		BackoffBase:       time.Minute,
		BackoffMax:        time.Hour,
		Now:               func() time.Time { return now },
	})
	g.failure("192.0.2.1") // one failure: over the budget, locked for a minute
	g.failure("192.0.2.2") // single failure below the source budget: no lockout
	g.mu.Lock()
	lockedUntil := g.source["192.0.2.1"].until
	g.mu.Unlock()

	// Inside the idle window both stay.
	now = now.Add(guardIdle - time.Minute)
	if !g.allowed("192.0.2.3") {
		t.Fatal("a fresh source was refused inside the idle window")
	}
	g.mu.Lock()
	if len(g.source) != 2 {
		g.mu.Unlock()
		t.Fatalf("source table = %d entries inside the idle window, want both", len(g.source))
	}
	g.mu.Unlock()

	// Past the idle window the unlocked source is reaped; the source that is
	// still locked while idle... its lockout has long expired by now, so both
	// are gone once a new attempt prunes them.
	now = lockedUntil.Add(guardIdle)
	g.failure("192.0.2.4")
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.source["192.0.2.2"]; ok {
		t.Fatal("an idle unlocked source was kept past the idle window")
	}
	if _, ok := g.source["192.0.2.1"]; ok {
		t.Fatal("an idle source with an expired lockout was kept past the idle window")
	}
	if _, ok := g.source["192.0.2.4"]; !ok {
		t.Fatal("the new source was not tracked")
	}
}

// TestLoginGuardKeepsActiveLockoutPastIdle pins the exception: a source that
// is still serving a lockout is never forgotten early, even if the idle
// window elapses while it is locked.
func TestLoginGuardKeepsActiveLockoutPastIdle(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := newLoginGuard(AuthConfig{
		MaxSourceFailures: 1,
		MaxGlobalFailures: 1000000,
		BackoffBase:       2 * time.Hour,
		BackoffMax:        4 * time.Hour,
		Now:               func() time.Time { return now },
	})
	g.failure("192.0.2.5")
	now = now.Add(guardIdle + time.Minute)
	if g.allowed("192.0.2.5") {
		t.Fatal("the locked source was accepted while its lockout is still running")
	}
	g.mu.Lock()
	st, ok := g.source["192.0.2.5"]
	g.mu.Unlock()
	if !ok {
		t.Fatal("an active lockout was pruned by the idle sweep")
	}
	if st.until.Sub(now) <= 0 {
		t.Fatal("lockout state was reset by the idle sweep")
	}
}

// TestLoginGuardEvictsEmptySourceKey pins F13: the eviction used the empty
// string as its "nothing selected yet" sentinel, but "" is a legal source key
// (clientip.ClientIP falls back to r.RemoteAddr, and a request without one
// yields ""). An entry under "" was therefore never evictable: the loop
// selected it and the delete was skipped, so the source table grew past
// maxGuardSources instead of making room for a new source.
func TestLoginGuardEvictsEmptySourceKey(t *testing.T) {
	now := time.Unix(1700000000, 0)
	g := newLoginGuard(AuthConfig{
		MaxSourceFailures: 1000,
		MaxGlobalFailures: 1000000,
		Now:               func() time.Time { return now },
	})
	g.mu.Lock()
	defer g.mu.Unlock()
	g.source[""] = &failState{last: now.Add(-2 * time.Hour)}
	g.source["10.0.0.1"] = &failState{last: now.Add(-time.Hour)}

	g.evictOldestSourceLocked()

	if _, ok := g.source[""]; ok {
		t.Fatal("the empty source key survived the eviction")
	}
	if _, ok := g.source["10.0.0.1"]; !ok {
		t.Fatal("the eviction dropped the newer source instead of the oldest one")
	}
	if len(g.source) != 1 {
		t.Fatalf("source table = %d entries after the eviction, want 1", len(g.source))
	}
}
