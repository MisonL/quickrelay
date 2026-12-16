package console

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLoginCapacityChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), capacityChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("capacity child failed: %v\n%s", err, out)
	}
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
