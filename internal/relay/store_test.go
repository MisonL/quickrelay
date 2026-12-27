package relay

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testCodeCharset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	testHostPubkey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEY host"
	testAgentPubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAGENTKEY agent"
)

func validCode(code string) bool {
	if len(code) != 7 || code[4] != '-' {
		return false
	}
	for i, r := range code {
		if i == 4 {
			continue
		}
		if !strings.ContainsRune(testCodeCharset, r) {
			return false
		}
	}
	return true
}

// fakeClock is an injectable clock for rate-limit and expiry tests.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func testConfig() Config {
	return Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	}
}

type infoBuilder struct{ n int }

func (b *infoBuilder) next() HostInfo {
	b.n++
	return HostInfo{
		Hostname:   fmt.Sprintf("PC-%03d", b.n),
		OS:         "windows",
		Arch:       "amd64",
		Version:    "test",
		HostPubkey: testHostPubkey,
		RemoteIP:   fmt.Sprintf("10.0.0.%d", b.n%250+1),
	}
}

func mustRegister(t *testing.T, st *Store, info HostInfo) *Session {
	t.Helper()
	sess, err := st.Register(info)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	return sess
}

func TestRegisterCreatesPendingSession(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	if sess.State != StatePending {
		t.Fatalf("state = %q, want pending", sess.State)
	}
	if !validCode(sess.Code) {
		t.Fatalf("pairing code is not valid")
	}
	if sess.HostPubkey != testHostPubkey {
		t.Fatalf("host pubkey = %q, want %q", sess.HostPubkey, testHostPubkey)
	}
	if !sess.Deadline.IsZero() {
		t.Fatalf("pending session must not have a deadline yet, got %v", sess.Deadline)
	}
	if len(st.Pending()) != 1 {
		t.Fatalf("Pending() = %d, want 1", len(st.Pending()))
	}
}

func TestRegisterRateLimit(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.RegisterBurst = 2
	cfg.RegisterRefill = time.Second
	st := NewStore(cfg)
	defer st.Stop()

	info := HostInfo{Hostname: "PC", HostPubkey: testHostPubkey, RemoteIP: "203.0.113.9"}
	if _, err := st.Register(info); err != nil {
		t.Fatalf("first Register: %v", err)
	}
	if _, err := st.Register(info); err != nil {
		t.Fatalf("second Register: %v", err)
	}
	if _, err := st.Register(info); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third Register = %v, want ErrRateLimited", err)
	}
	clock.Advance(1100 * time.Millisecond)
	if _, err := st.Register(info); err != nil {
		t.Fatalf("Register after refill: %v", err)
	}
}

func TestRegisterPendingCap(t *testing.T) {
	st := NewStore(Config{SessionTTL: time.Minute, TokenTTL: time.Minute, MaxPending: 2})
	defer st.Stop()
	b := &infoBuilder{}
	mustRegister(t, st, b.next())
	mustRegister(t, st, b.next())
	if _, err := st.Register(b.next()); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("Register over pending cap = %v, want ErrTooManyPending", err)
	}
}

func TestApproveRequiresMatchingCode(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())

	if _, err := st.Approve(sess.ID, "WRNG-00"); !errors.Is(err, ErrCodeMismatch) {
		t.Fatalf("Approve(wrong code) = %v, want ErrCodeMismatch", err)
	}
	got, _ := st.Get(sess.ID)
	if got.State != StatePending {
		t.Fatalf("state after wrong code = %q, want pending", got.State)
	}

	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve(correct code): %v", err)
	}
	if token == "" {
		t.Fatal("Approve returned empty token")
	}
	got, _ = st.Get(sess.ID)
	if got.State != StateApproved {
		t.Fatalf("state = %q, want approved", got.State)
	}
	if got.Deadline.IsZero() {
		t.Fatal("approved session has no deadline")
	}
	if diff := got.Deadline.Sub(got.ApprovedAt); diff != time.Minute {
		t.Fatalf("deadline offset = %v, want 1m", diff)
	}
	if _, err := st.Approve(sess.ID, sess.Code); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("second Approve = %v, want ErrInvalidState", err)
	}
}

func TestConsumeTokenBindsAgentKeyOnce(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if err := st.SetHostConnected(sess.ID, true); err != nil {
		t.Fatalf("SetHostConnected: %v", err)
	}

	got, err := st.ConsumeToken(token, testAgentPubkey)
	if err != nil {
		t.Fatalf("ConsumeToken: %v", err)
	}
	if got.State != StateActive {
		t.Fatalf("state = %q, want active", got.State)
	}
	if got.AgentPubkey != testAgentPubkey {
		t.Fatalf("agent pubkey = %q", got.AgentPubkey)
	}
	if _, err := st.ConsumeToken(token, testAgentPubkey); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("second ConsumeToken = %v, want ErrTokenUsed", err)
	}
	if _, err := st.IssueNewLink(sess.ID); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("IssueNewLink(active) = %v, want ErrInvalidState", err)
	}
}

func TestConsumeRequiresLiveHost(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if _, err := st.ConsumeToken(token, testAgentPubkey); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("ConsumeToken(host offline) = %v, want ErrInvalidState", err)
	}
	// The failed attempt must not burn the token.
	if err := st.SetHostConnected(sess.ID, true); err != nil {
		t.Fatalf("SetHostConnected: %v", err)
	}
	if _, err := st.ConsumeToken(token, testAgentPubkey); err != nil {
		t.Fatalf("ConsumeToken after host returned: %v", err)
	}
}

func TestTokenExpiry(t *testing.T) {
	cfg := testConfig()
	cfg.TokenTTL = 30 * time.Millisecond
	st := NewStore(cfg)
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_ = st.SetHostConnected(sess.ID, true)
	time.Sleep(80 * time.Millisecond)
	if _, err := st.ConsumeToken(token, testAgentPubkey); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ConsumeToken after expiry = %v, want ErrTokenExpired", err)
	}
}

func TestUnknownTokenRejected(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	if _, err := st.ConsumeToken("never-issued", testAgentPubkey); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("ConsumeToken(unknown) = %v, want ErrTokenInvalid", err)
	}
}

func TestIssueNewLinkRevokesOldToken(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	oldToken, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_ = st.SetHostConnected(sess.ID, true)

	if _, err := st.IssueNewLink(sess.ID); err != nil {
		t.Fatalf("IssueNewLink: %v", err)
	}
	if _, err := st.ConsumeToken(oldToken, testAgentPubkey); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("ConsumeToken(old) = %v, want ErrTokenInvalid after reissue", err)
	}
	newToken, err := st.IssueNewLink(sess.ID)
	if err != nil {
		t.Fatalf("second IssueNewLink: %v", err)
	}
	if _, err := st.ConsumeToken(newToken, testAgentPubkey); err != nil {
		t.Fatalf("ConsumeToken(new): %v", err)
	}
}

func TestIssueNewLinkRequiresLiveHost(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	if _, err := st.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if _, err := st.IssueNewLink(sess.ID); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("IssueNewLink(host offline) = %v, want ErrInvalidState", err)
	}
}

func TestApprovalTTLClosesSession(t *testing.T) {
	cfg := testConfig()
	cfg.SessionTTL = 80 * time.Millisecond
	st := NewStore(cfg)
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())

	// Pending sessions do not run on the session TTL.
	time.Sleep(120 * time.Millisecond)
	if got, _ := st.Get(sess.ID); got.State != StatePending {
		t.Fatalf("pending session closed before approval: %q", got.State)
	}

	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := st.Get(sess.ID)
		if got.State == StateClosed {
			if got.CloseReason != "ttl" {
				t.Fatalf("close reason = %q, want ttl", got.CloseReason)
			}
			if _, err := st.ConsumeToken(token, testAgentPubkey); !errors.Is(err, ErrTokenInvalid) {
				t.Fatalf("ConsumeToken after ttl close = %v, want ErrTokenInvalid", err)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("session did not close after approval TTL")
}

func TestCloseRevokesToken(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if err := st.Close(sess.ID, "agent-lost"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, _ := st.Get(sess.ID)
	if got.State != StateClosed || got.CloseReason != "agent-lost" {
		t.Fatalf("closed session state=%q reason=%q, want closed/agent-lost", got.State, got.CloseReason)
	}
	if _, err := st.ConsumeToken(token, testAgentPubkey); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("ConsumeToken after close = %v, want ErrTokenInvalid", err)
	}
	if _, err := st.Approve(sess.ID, sess.Code); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Approve(closed) = %v, want ErrInvalidState", err)
	}
	if len(st.Pending())+len(st.Approved())+len(st.Active()) != 0 {
		t.Fatal("closed session still listed as pending/approved/active")
	}
}

func TestConcurrentRegisterApproveConsume(t *testing.T) {
	cfg := testConfig()
	cfg.MaxPending = 200
	st := NewStore(cfg)
	defer st.Stop()

	const n = 100
	b := &infoBuilder{}
	sessions := make([]*Session, n)
	for i := range sessions {
		sessions[i] = mustRegister(t, st, b.next())
	}

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for _, sess := range sessions {
		sess := sess
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := st.Approve(sess.ID, sess.Code)
			if err != nil {
				errs <- err
				return
			}
			if err := st.SetHostConnected(sess.ID, true); err != nil {
				errs <- err
				return
			}
			if _, err := st.ConsumeToken(token, testAgentPubkey); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent flow: %v", err)
	}
	if len(st.Active()) != n {
		t.Fatalf("active sessions = %d, want %d", len(st.Active()), n)
	}
}

func TestConsumeVersusCloseRace(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_ = st.SetHostConnected(sess.ID, true)

	var wg sync.WaitGroup
	wg.Add(2)
	var consumed atomic.Bool
	go func() {
		defer wg.Done()
		if _, err := st.ConsumeToken(token, testAgentPubkey); err == nil {
			consumed.Store(true)
		}
	}()
	go func() {
		defer wg.Done()
		_ = st.Close(sess.ID, "host-lost")
	}()
	wg.Wait()

	got, _ := st.Get(sess.ID)
	if got.State != StateClosed {
		t.Fatalf("final state = %q, want closed", got.State)
	}
	if consumed.Load() {
		t.Log("consume won the race before close; session still closed afterwards")
	}
	if _, err := st.ConsumeToken(token, testAgentPubkey); err == nil {
		t.Fatal("token still redeemable after close")
	}
}

func TestCloseSubscribersNotified(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	sess := mustRegister(t, st, (&infoBuilder{}).next())
	got := make(chan string, 1)
	st.SubscribeClose(func(id, reason string) { got <- reason })
	if err := st.Close(sess.ID, "agent-lost"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case reason := <-got:
		if reason != "agent-lost" {
			t.Fatalf("callback reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("close subscriber was not called")
	}
}

func TestCodeExpiryClosesPendingAndRejectsApprove(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	if got, _ := st.Get(sess.ID); !got.CodeExpiresAt.Equal(clock.Now().Add(time.Minute)) {
		t.Fatalf("CodeExpiresAt = %v, want %v", got.CodeExpiresAt, clock.Now().Add(time.Minute))
	}

	clock.Advance(2 * time.Minute)
	if _, err := st.Approve(sess.ID, sess.Code); !errors.Is(err, ErrCodeExpired) {
		t.Fatalf("Approve after code expiry = %v, want ErrCodeExpired", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := st.Get(sess.ID)
		if got.State == StateClosed {
			if got.CloseReason != "code-expired" {
				t.Fatalf("close reason = %q, want code-expired", got.CloseReason)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("pending session was not reaped after its code expired")
}

// TestApproveAfterReapReportsCodeExpired pins the sentinel for the field
// report: once a listing or the janitor has reaped the expired pending
// session, a late approve must read as an expired code, not as a state
// conflict. A session closed for any other reason keeps ErrInvalidState.
func TestApproveAfterReapReportsCodeExpired(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	clock.Advance(2 * time.Minute)
	st.Pending() // reaps the expired pending session on the fake clock
	got, _ := st.Get(sess.ID)
	if got.State != StateClosed || got.CloseReason != closeReasonCodeExpired {
		t.Fatalf("reaped state=%q reason=%q, want closed/code-expired", got.State, got.CloseReason)
	}
	if _, err := st.Approve(sess.ID, sess.Code); !errors.Is(err, ErrCodeExpired) {
		t.Fatalf("Approve after reap = %v, want ErrCodeExpired", err)
	}
}

func TestApprovalClockDeadlineClosesWithoutAgent(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.SessionTTL = time.Minute
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	if _, err := st.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	got, _ := st.Get(sess.ID)
	if diff := got.Deadline.Sub(got.ApprovedAt); diff != time.Minute {
		t.Fatalf("deadline offset = %v, want 1m", diff)
	}
	if got.State != StateApproved {
		t.Fatalf("state = %q", got.State)
	}

	clock.Advance(61 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, _ = st.Get(sess.ID)
		if got.State == StateClosed && got.CloseReason == "ttl" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("approved session not closed by the clock: state=%q reason=%q", got.State, got.CloseReason)
}

func TestTokenNeverOutlivesSessionDeadline(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.TokenTTL = time.Hour
	cfg.SessionTTL = time.Minute
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_ = st.SetHostConnected(sess.ID, true)
	clock.Advance(2 * time.Minute) // past the session deadline, inside the token TTL
	if _, err := st.ConsumeToken(token, testAgentPubkey); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ConsumeToken past the session deadline = %v, want ErrTokenExpired", err)
	}
}

func TestIssueNewLinkDoesNotExtendDeadline(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.TokenTTL = time.Minute
	cfg.SessionTTL = 10 * time.Minute
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	if _, err := st.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_ = st.SetHostConnected(sess.ID, true)
	before, _ := st.Get(sess.ID)

	clock.Advance(30 * time.Second)
	token, err := st.IssueNewLink(sess.ID)
	if err != nil {
		t.Fatalf("IssueNewLink: %v", err)
	}
	after, _ := st.Get(sess.ID)
	if !after.Deadline.Equal(before.Deadline) {
		t.Fatalf("reissue moved the deadline from %v to %v", before.Deadline, after.Deadline)
	}
	if _, err := st.ConsumeToken(token, testAgentPubkey); err != nil {
		t.Fatalf("ConsumeToken after reissue: %v", err)
	}
}

func TestIssueNewLinkRejectsExpiredApprovedSession(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.SessionTTL = time.Minute
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	if _, err := st.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_ = st.SetHostConnected(sess.ID, true)
	clock.Advance(2 * time.Minute)
	if _, err := st.IssueNewLink(sess.ID); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("IssueNewLink on an expired session = %v, want ErrInvalidState", err)
	}
}

func TestExpiredPendingReapedLazilyOnRegister(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	cfg.MaxPending = 1
	cfg.JanitorInterval = time.Hour // isolate lazy reaping from the background janitor
	st := NewStore(cfg)
	defer st.Stop()

	first := mustRegister(t, st, (&infoBuilder{}).next())
	clock.Advance(2 * time.Minute)

	second, err := st.Register((&infoBuilder{}).next())
	if err != nil {
		t.Fatalf("Register after the pending code expired = %v, want success", err)
	}
	got, _ := st.Get(first.ID)
	if got.State != StateClosed || got.CloseReason != "code-expired" {
		t.Fatalf("expired pending state=%q reason=%q, want closed/code-expired", got.State, got.CloseReason)
	}
	pending := st.Pending()
	if len(pending) != 1 || pending[0].ID != second.ID {
		t.Fatalf("Pending count=%d matchesSecond=%v, want only the new session",
			len(pending), len(pending) == 1 && pending[0].ID == second.ID)
	}
}

func TestExpiredPendingReapedLazilyOnPendingList(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	cfg.JanitorInterval = time.Hour
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	clock.Advance(2 * time.Minute)

	if pending := st.Pending(); len(pending) != 0 {
		t.Fatalf("Pending still lists %d expired sessions, want 0", len(pending))
	}
	got, _ := st.Get(sess.ID)
	if got.State != StateClosed || got.CloseReason != "code-expired" {
		t.Fatalf("expired pending after listing state=%q reason=%q, want closed/code-expired", got.State, got.CloseReason)
	}
}

func TestClosedSessionsAndIdleBucketsAreReaped(t *testing.T) {
	clock := newFakeClock()
	st := NewStore(Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		Now:             clock.Now,
		RegisterBurst:   2,
		RegisterRefill:  time.Minute,
		ClosedRetention: time.Minute,
		JanitorInterval: time.Hour,
	})
	defer st.Stop()

	a := mustRegister(t, st, HostInfo{Hostname: "a", HostPubkey: testHostPubkey, RemoteIP: "192.0.2.1"})
	b := mustRegister(t, st, HostInfo{Hostname: "b", HostPubkey: testHostPubkey, RemoteIP: "192.0.2.2"})
	if err := st.Close(a.ID, "test"); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, ok := st.Get(a.ID); !ok {
		t.Fatal("closed session disappeared before retention elapsed")
	}
	if st.limiter.size() < 2 {
		t.Fatalf("limiter buckets = %d, want at least 2", st.limiter.size())
	}

	clock.Advance(11 * time.Minute)
	st.reapNow()

	if _, ok := st.Get(a.ID); ok {
		t.Fatal("closed session was not reaped after retention")
	}
	if _, ok := st.Get(b.ID); !ok {
		t.Fatal("pending session was reaped")
	}
	if got := st.limiter.size(); got != 0 {
		t.Fatalf("limiter buckets after pruning = %d, want 0", got)
	}
}

// TestCloseDrainSealsAfterWait pins the drain invariant: wait blocks until
// active subscribers finish, and once it returns no async subscriber can be
// reserved again (a later Close runs its subscriber inline instead).
func TestCloseDrainSealsAfterWait(t *testing.T) {
	d := newCloseDrain()
	if !d.begin() {
		t.Fatal("the drain refused a subscriber before being sealed")
	}
	waitDone := make(chan struct{})
	go func() {
		d.wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("wait returned while a reserved subscriber was still active")
	case <-time.After(30 * time.Millisecond):
	}
	d.done()
	select {
	case <-waitDone:
	case <-time.After(time.Second):
		t.Fatal("wait did not return after the active subscriber finished")
	}
	if d.begin() {
		t.Fatal("the drain accepted an async subscriber after wait sealed it")
	}
	// A slot reserved after the seal still counts until done, so a later wait
	// (the second shutdown pass) cannot return from under an inline subscriber.
	secondDone := make(chan struct{})
	go func() {
		d.wait()
		close(secondDone)
	}()
	select {
	case <-secondDone:
		t.Fatal("a later wait returned while a sealed-drain subscriber was active")
	case <-time.After(30 * time.Millisecond):
	}
	d.done()
	select {
	case <-secondDone:
	case <-time.After(time.Second):
		t.Fatal("a later wait did not return after the sealed-drain subscriber finished")
	}
}

// TestWaitCloseSubscribersWaitsForConcurrentClose covers the shutdown drain
// with real sessions: it blocks while close subscribers run, returns only after
// they finish, and later closes run their subscribers inline (sealed) so
// teardown is never dropped.
func TestWaitCloseSubscribersWaitsForConcurrentClose(t *testing.T) {
	st := NewStore(Config{
		SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test",
		RegisterBurst: 64, RegisterRefill: time.Second,
	})
	defer st.Stop()

	const n = 8
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		sess, err := st.Register(HostInfo{
			Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test",
			HostPubkey: testHostPubkey, RemoteIP: "192.0.2.1",
		})
		if err != nil {
			t.Fatalf("Register: %v", err)
		}
		ids = append(ids, sess.ID)
	}

	release := make(chan struct{})
	// Deferred unblock barrier (item 202): the parked subscribers hold drain
	// slots, so every unwinding path must release them - the same idiom as
	// the TestSessionEvent... barrier below and in handler/audit tests.
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var started, finished atomic.Int32
	st.SubscribeClose(func(string, string) {
		started.Add(1)
		<-release
		finished.Add(1)
	})

	var closes sync.WaitGroup
	for _, id := range ids {
		closes.Add(1)
		go func(id string) {
			defer closes.Done()
			_ = st.Close(id, "test")
		}(id)
	}
	deadline := time.Now().Add(3 * time.Second)
	for started.Load() < n && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := started.Load(); got != n {
		t.Fatalf("close subscribers started = %d, want %d", got, n)
	}

	waitDone := make(chan struct{})
	go func() {
		st.WaitCloseSubscribers()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("WaitCloseSubscribers returned while close subscribers were blocked")
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("WaitCloseSubscribers did not return after the subscribers finished")
	}
	closes.Wait()
	if got := finished.Load(); got != n {
		t.Fatalf("close subscribers finished = %d, want %d", got, n)
	}

	// Sealed drain: a close after the wait runs its subscriber inline, before
	// Close returns.
	late, err := st.Register(HostInfo{
		Hostname: "PC-LATE", OS: "linux", Arch: "amd64", Version: "test",
		HostPubkey: testHostPubkey, RemoteIP: "192.0.2.2",
	})
	if err != nil {
		t.Fatalf("Register late: %v", err)
	}
	before := finished.Load()
	if err := st.Close(late.ID, "late"); err != nil {
		t.Fatalf("Close late: %v", err)
	}
	if got := finished.Load(); got != before+1 {
		t.Fatalf("late close did not run its subscriber inline before returning (finished %d -> %d)", before, got)
	}
}

// TestWaitCloseSubscribersCoversCloseBeforeSubscriberSpawn covers the window
// where Close has already marked the session closed and is blocked in the
// synchronous OnSessionEvent (the durable close record fsync), before its
// teardown subscriber is dispatched. The drain slot must be reserved at the
// state change, so a concurrent WaitCloseSubscribers still counts this Close
// and cannot return (letting shutdown close the audit file) before the
// teardown ran.
func TestWaitCloseSubscribersCoversCloseBeforeSubscriberSpawn(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	st := NewStore(Config{
		SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test",
		OnSessionEvent: func(_ Session, event string) {
			if event != "closed" {
				return
			}
			enterOnce.Do(func() { close(entered) })
			<-release
		},
	})
	defer st.Stop()

	sess, err := st.Register(HostInfo{
		Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test",
		HostPubkey: testHostPubkey, RemoteIP: "192.0.2.1",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	var teardownDone atomic.Bool
	st.SubscribeClose(func(string, string) { teardownDone.Store(true) })

	closeDone := make(chan error, 1)
	go func() { closeDone <- st.Close(sess.ID, "test") }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("Close never reached the durable close record")
	}

	waitDone := make(chan struct{})
	go func() {
		st.WaitCloseSubscribers()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("WaitCloseSubscribers returned while a Close was blocked before spawning its teardown")
	case <-time.After(50 * time.Millisecond):
	}

	unblock()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("WaitCloseSubscribers did not return after the blocked Close finished")
	}
	// Bounded receive (item 202): closeDone is buffered and the Close
	// goroutine sends after releasing its drain slot, which the bounded
	// waitDone wait above already observed; the select keeps a regression
	// that leaves Send unexecuted from hanging the package.
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close goroutine never returned its result after the drain")
	}
	if !teardownDone.Load() {
		t.Fatal("WaitCloseSubscribers returned before the teardown subscriber ran")
	}
}

// TestLazyExpiryCloseSubscribersHoldDrainSlot covers the shutdown drain for
// lazily reaped pending sessions: notifyClosed reserves drain slots at expiry
// time, so WaitCloseSubscribers waits for their teardown (including its
// unknown-record settlement) instead of returning while it is still running.
func TestLazyExpiryCloseSubscribersHoldDrainSlot(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	cfg.JanitorInterval = time.Hour
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	started := make(chan struct{})
	release := make(chan struct{})
	// Deferred unblock barrier (item 202): release the parked subscriber on
	// every unwinding path, matching the idempotent unblock style used by
	// the sibling drain tests (leak hygiene on failed runs).
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	finished := make(chan struct{})
	var startOnce sync.Once
	st.SubscribeClose(func(id, reason string) {
		if id != sess.ID || reason != closeReasonCodeExpired {
			t.Errorf("close subscriber = (%s, %s), want (%s, %s)", id, reason, sess.ID, closeReasonCodeExpired)
		}
		startOnce.Do(func() { close(started) })
		<-release
		close(finished)
	})

	clock.Advance(2 * time.Minute)
	if pending := st.Pending(); len(pending) != 0 {
		t.Fatalf("Pending still lists %d expired sessions", len(pending))
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("close subscriber for the expired pending session never started")
	}

	waitDone := make(chan struct{})
	go func() {
		st.WaitCloseSubscribers()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("WaitCloseSubscribers returned while the lazy-expiry teardown was still running")
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("WaitCloseSubscribers did not return after the teardown finished")
	}
	select {
	case <-finished:
	default:
		t.Fatal("teardown had not finished when WaitCloseSubscribers returned")
	}
}

// TestLazyExpiryAfterDrainSealRunsInline pins the sealed half of the drain
// contract for lazy expiry: once shutdown has sealed the drain, a late handler
// triggering pending expiry runs the teardown inline before Pending returns,
// so it cannot outlive the caller into the audit close.
func TestLazyExpiryAfterDrainSealRunsInline(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	cfg.JanitorInterval = time.Hour
	st := NewStore(cfg)
	defer st.Stop()

	mustRegister(t, st, (&infoBuilder{}).next())
	st.WaitCloseSubscribers() // seal the drain like shutdown's final sweep

	var ran atomic.Bool
	st.SubscribeClose(func(string, string) {
		time.Sleep(20 * time.Millisecond)
		ran.Store(true)
	})
	clock.Advance(2 * time.Minute)
	st.Pending() // lazy expiry of the sealed store
	if !ran.Load() {
		t.Fatal("sealed drain did not run the lazy-expiry teardown inline before Pending returned")
	}
	// The sealed path still reserves and releases a drain slot per
	// notification: an implementation that skips reserveCloseLocked would
	// leave the counter negative here even though the inline run looks right.
	st.closeDrain.mu.Lock()
	active := st.closeDrain.active
	st.closeDrain.mu.Unlock()
	if active != 0 {
		t.Fatalf("drain active slots after inline expiry = %d, want 0", active)
	}
}

// TestLazyExpirySessionEventIsDrained pins that the durable session-close
// callback is part of the same drain as the teardown subscribers: a lazy
// expiry's OnSessionEvent record cannot still be in flight after
// WaitCloseSubscribers returns.
func TestLazyExpirySessionEventIsDrained(t *testing.T) {
	clock := newFakeClock()
	entered := make(chan struct{})
	release := make(chan struct{})
	// Deferred unblock barrier (item 202): release the parked subscriber on
	// every unwinding path, matching the idempotent unblock style used by
	// the sibling drain tests (leak hygiene on failed runs).
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = time.Minute
	cfg.JanitorInterval = time.Hour
	cfg.OnSessionEvent = func(_ Session, event string) {
		if event != "closed" {
			return
		}
		close(entered)
		<-release
	}
	st := NewStore(cfg)
	defer st.Stop()
	mustRegister(t, st, (&infoBuilder{}).next())

	clock.Advance(2 * time.Minute)
	st.Pending()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("closed session event never fired")
	}

	waitDone := make(chan struct{})
	go func() {
		st.WaitCloseSubscribers()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("WaitCloseSubscribers returned while the lazy-expiry session event was still running")
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("WaitCloseSubscribers did not return after the session event finished")
	}
}

// TestReapClosedSessionKeepsReusedPairingCode pins the code-table ownership
// check: an expired pending session releases its code, the same code can be
// handed to a new session, and reaping the old closed session later must not
// delete the new session's reservation.
func TestReapClosedSessionKeepsReusedPairingCode(t *testing.T) {
	clock := newFakeClock()
	cfg := testConfig()
	cfg.Now = clock.Now
	cfg.CodeTTL = 5 * time.Minute
	cfg.ClosedRetention = time.Minute
	cfg.JanitorInterval = time.Hour
	st := NewStore(cfg)
	defer st.Stop()

	old := mustRegister(t, st, (&infoBuilder{}).next())
	clock.Advance(6 * time.Minute)
	st.Pending() // expires old and releases its code
	if got, _ := st.Get(old.ID); got.State != StateClosed || got.CloseReason != closeReasonCodeExpired {
		t.Fatalf("old session state=%q reason=%q, want closed/code-expired", got.State, got.CloseReason)
	}

	// The code generator is random, so hand the released code to a new pending
	// session directly: this is the state a collision would produce.
	fresh := mustRegister(t, st, (&infoBuilder{}).next())
	st.mu.Lock()
	st.sessions[fresh.ID].Code = old.Code
	st.codes[old.Code] = fresh.ID
	st.mu.Unlock()

	// Reap the old closed session past the retention window; the new session's
	// code is still valid.
	clock.Advance(2 * time.Minute)
	st.reapNow()
	if _, ok := st.Get(old.ID); ok {
		t.Fatal("old closed session was not reaped")
	}

	st.mu.Lock()
	owner := st.codes[old.Code]
	st.mu.Unlock()
	if owner != fresh.ID {
		t.Fatalf("code reservation after reaping the old session = %q, want %q", owner, fresh.ID)
	}
	got, ok := st.Get(fresh.ID)
	if !ok || got.State != StatePending || got.Code != old.Code {
		// Session carries the pairing code and pubkeys, so print only the
		// decision fields: a full struct dump would put the code in CI logs.
		t.Fatalf("fresh session: found=%v state=%q codeReused=%v, want pending with the reused code",
			ok, got.State, got.Code == old.Code)
	}
}

// TestReleaseCodeLockedChecksOwner covers the ownership check directly: only
// the session the code table points at may release the reservation.
func TestReleaseCodeLockedChecksOwner(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	st.mu.Lock()
	st.codes["ABCD-EF"] = "new-session"
	st.releaseCodeLocked(&Session{ID: "old-session", Code: "ABCD-EF"})
	kept := st.codes["ABCD-EF"]
	st.releaseCodeLocked(&Session{ID: "new-session", Code: "ABCD-EF"})
	_, still := st.codes["ABCD-EF"]
	st.mu.Unlock()
	if kept != "new-session" {
		t.Fatalf("code owner after a stale release = %q, want new-session", kept)
	}
	if still {
		t.Fatal("the owning session's release did not delete its code")
	}
}

// TestWaitCloseSubscribersWaitsForSessionEvents pins the drain coverage for
// the registered and approved session events: like Close and lazy expiry,
// they reserve a drain slot under the store lock, so shutdown's
// WaitCloseSubscribers cannot return (and let the audit file close) while the
// event callback is still in flight.
func TestWaitCloseSubscribersWaitsForSessionEvents(t *testing.T) {
	for _, event := range []string{"registered", "approved"} {
		t.Run(event, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			// Deferred unblock barrier (item 202): release the parked session
			// event on every unwinding path (drain slot leak hygiene).
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			var enterOnce sync.Once
			cfg := testConfig()
			cfg.OnSessionEvent = func(_ Session, ev string) {
				if ev != event {
					return
				}
				enterOnce.Do(func() { close(entered) })
				<-release
			}
			st := NewStore(cfg)
			defer st.Stop()

			var err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				sess, regErr := st.Register((&infoBuilder{}).next())
				if regErr != nil {
					err = regErr
					return
				}
				if event == "approved" {
					_, err = st.Approve(sess.ID, sess.Code)
				}
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("session event never fired")
			}

			waitDone := make(chan struct{})
			go func() {
				st.WaitCloseSubscribers()
				close(waitDone)
			}()
			select {
			case <-waitDone:
				t.Fatal("WaitCloseSubscribers returned while the session event was still running")
			case <-time.After(50 * time.Millisecond):
			}
			unblock()
			select {
			case <-waitDone:
			case <-time.After(2 * time.Second):
				t.Fatal("WaitCloseSubscribers did not return after the session event finished")
			}
			// Bounded receive (item 202): done closes when the goroutine
			// driving Register/Approve returns; waitDone above proves the
			// event callback finished, but not yet that the goroutine's
			// deferred close ran, so wait with a bound instead of bare.
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s goroutine never finished after its event callback", event)
			}
			if err != nil {
				t.Fatalf("%s failed: %v", event, err)
			}
		})
	}
}

// TestSessionEventsRunInOrder pins that the session-event callbacks of one
// session run in state order: registered, then approved, then closed. The
// registered and approved callbacks are dispatched in the background while
// closed runs synchronously in Close, so without a per-session chain the
// closed record can overtake the earlier ones and the audit file shows a
// session closed before it was approved.
func TestSessionEventsRunInOrder(t *testing.T) {
	registeredEntered := make(chan struct{})
	approvedEntered := make(chan struct{})
	closedEntered := make(chan struct{})
	releaseRegistered := make(chan struct{})
	releaseApproved := make(chan struct{})
	// Deferred unblock barriers (item 202): both background callbacks park on
	// these channels holding drain slots; every unwinding path releases them
	// (the deferred st.Stop itself does not join the drain).
	var unblockRegistered, unblockApproved sync.Once
	defer unblockRegistered.Do(func() { close(releaseRegistered) })
	defer unblockApproved.Do(func() { close(releaseApproved) })
	var mu sync.Mutex
	var events []string
	cfg := testConfig()
	cfg.OnSessionEvent = func(_ Session, event string) {
		switch event {
		case "registered":
			close(registeredEntered)
			<-releaseRegistered
		case "approved":
			close(approvedEntered)
			<-releaseApproved
		case "closed":
			close(closedEntered)
		}
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	}
	st := NewStore(cfg)
	defer st.Stop()

	sess := mustRegister(t, st, (&infoBuilder{}).next())
	select {
	case <-registeredEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("registered callback never ran")
	}

	if _, err := st.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	closed := make(chan error, 1)
	go func() { closed <- st.Close(sess.ID, "test") }()

	// The closed callback cannot start while the registered callback is
	// still blocked; without the chain, Close's synchronous closed callback
	// runs immediately and overtakes the background callbacks.
	select {
	case <-closedEntered:
		t.Fatal("closed callback ran before the registered/approved callbacks finished")
	case <-time.After(200 * time.Millisecond):
	}

	unblockRegistered.Do(func() { close(releaseRegistered) })
	select {
	case <-approvedEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("approved callback never ran after registered finished")
	}
	unblockApproved.Do(func() { close(releaseApproved) })

	select {
	case <-closedEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("closed callback never ran")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}

	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	want := []string{"registered", "approved", "closed"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("session events ran in order %v, want %v", got, want)
	}
}

// TestLinkTTLCappedBySessionTTL pins the effective link lifetime: the token
// TTL capped by the session TTL, matching Approve/IssueNewLink's
// earliest(now+TokenTTL, deadline).
func TestLinkTTLCappedBySessionTTL(t *testing.T) {
	cases := []struct {
		name       string
		sessionTTL time.Duration
		tokenTTL   time.Duration
		want       time.Duration
	}{
		{"token shorter", 10 * time.Minute, 5 * time.Minute, 5 * time.Minute},
		{"session shorter", 3 * time.Minute, 7 * time.Minute, 3 * time.Minute},
		{"equal", 5 * time.Minute, 5 * time.Minute, 5 * time.Minute},
		{"no token ttl", time.Minute, 0, 0},
		{"no session ttl", 0, 5 * time.Minute, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := NewStore(Config{SessionTTL: tc.sessionTTL, TokenTTL: tc.tokenTTL})
			defer st.Stop()
			if got := st.LinkTTL(); got != tc.want {
				t.Fatalf("LinkTTL() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRegisterSanitizesDisplayFields pins the store-level cleanup: even a
// caller that hands Register an unclean HostInfo (bypassing the hello ingress)
// gets the same folded, format-character-free display fields the console
// approval list, reissue page and audit record render.
func TestRegisterSanitizesDisplayFields(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()

	info := (&infoBuilder{}).next()
	info.Hostname = "PC‮evil"
	info.OS = "win‮dows"
	info.Arch = "amd‮64"
	info.Version = "v1‮0"
	sess := mustRegister(t, st, info)
	if sess.Hostname != "PCevil" || sess.OS != "windows" || sess.Arch != "amd64" || sess.Version != "v10" {
		t.Fatalf("stored display fields = %q/%q/%q/%q, want the format characters dropped", sess.Hostname, sess.OS, sess.Arch, sess.Version)
	}
	if got, ok := st.Get(sess.ID); !ok || strings.Contains(got.Hostname, "‮") {
		t.Fatalf("Get hostname = %q, want sanitized text", got.Hostname)
	}
}
