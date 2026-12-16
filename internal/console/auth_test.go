package console

import (
	"strings"
	"testing"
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

// TestLoginWorkFactorAndInflightBudget pins the memory bound behind the login
// check: 32 MiB per Argon2id verification with at most two in flight stays at
// 64 MiB, which is what the README's 128 MiB minimum is built on.
func TestLoginWorkFactorAndInflightBudget(t *testing.T) {
	hash := hashPassword("synthetic-credential")
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=32768,t=1,p=4$") {
		t.Fatalf("hash parameters = %q, want m=32768,t=1,p=4", strings.SplitN(hash, "$", 3)[2])
	}
	if argon2MemoryKiB*1024 != 32<<20 {
		t.Fatalf("argon2 memory = %d KiB, want 32 MiB", argon2MemoryKiB)
	}
	if defaultMaxInflight != 2 {
		t.Fatalf("default in-flight budget = %d, want 2", defaultMaxInflight)
	}
	if peak := int64(argon2MemoryKiB) * 1024 * defaultMaxInflight; peak > 64<<20 {
		t.Fatalf("login peak = %d bytes, want at most 64 MiB", peak)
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
