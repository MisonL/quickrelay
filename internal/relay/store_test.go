package relay

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const testCodeCharset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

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

func testConfig() Config {
	return Config{
		SessionTTL:  5 * time.Second,
		TokenTTL:    2 * time.Second,
		ExternalURL: "https://relay.example.test",
	}
}

func TestRegisterCreatesPendingSessionWithValidCode(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()

	before := time.Now()
	s := st.Register(HostInfo{Hostname: "PC-01", OS: "windows", Arch: "amd64", Version: "0.0.1"})
	if s.ID == "" {
		t.Fatal("session has empty ID")
	}
	if !validCode(s.Code) {
		t.Fatalf("code %q is not a valid pairing code", s.Code)
	}
	if s.State != StatePending {
		t.Fatalf("state = %q, want %q", s.State, StatePending)
	}
	if s.Hostname != "PC-01" || s.OS != "windows" || s.Arch != "amd64" {
		t.Fatalf("host info not propagated: %+v", s)
	}
	if s.Deadline.Before(before.Add(5*time.Second - time.Second)) {
		t.Fatalf("deadline %v not derived from SessionTTL", s.Deadline)
	}
	pending := st.Pending()
	if len(pending) != 1 || pending[0].ID != s.ID {
		t.Fatalf("Pending() = %+v, want the registered session", pending)
	}

	s2 := st.Register(HostInfo{Hostname: "PC-02"})
	if s2.ID == s.ID || s2.Code == s.Code {
		t.Fatalf("second registration collided: %+v vs %+v", s, s2)
	}
}

func TestApproveIssuesOneTimeToken(t *testing.T) {
	cfg := testConfig()
	st := NewStore(cfg)
	defer st.Stop()

	s := st.Register(HostInfo{Hostname: "PC-01"})
	remoteURL, err := st.Approve(s.ID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	prefix := cfg.ExternalURL + "/r/"
	if !strings.HasPrefix(remoteURL, prefix) {
		t.Fatalf("remote URL %q missing prefix %q", remoteURL, prefix)
	}
	token := strings.TrimPrefix(remoteURL, prefix)
	if token == "" {
		t.Fatal("remote URL carries empty token")
	}

	got, err := st.ConsumeToken(token)
	if err != nil {
		t.Fatalf("ConsumeToken: %v", err)
	}
	if got.ID != s.ID {
		t.Fatalf("consumed session %q, want %q", got.ID, s.ID)
	}
	if _, err := st.ConsumeToken(token); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("second ConsumeToken error = %v, want ErrTokenUsed", err)
	}
	if _, err := st.Approve(s.ID); !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("second Approve error = %v, want ErrAlreadyApproved", err)
	}
}

func TestTokenExpiry(t *testing.T) {
	cfg := testConfig()
	cfg.TokenTTL = 30 * time.Millisecond
	st := NewStore(cfg)
	defer st.Stop()

	s := st.Register(HostInfo{Hostname: "PC-01"})
	remoteURL, err := st.Approve(s.ID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	token := strings.TrimPrefix(remoteURL, cfg.ExternalURL+"/r/")
	time.Sleep(80 * time.Millisecond)
	if _, err := st.ConsumeToken(token); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("ConsumeToken after expiry = %v, want ErrTokenExpired", err)
	}
}

func TestUnknownTokenRejected(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	if _, err := st.ConsumeToken("never-issued"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("ConsumeToken(unknown) = %v, want ErrTokenInvalid", err)
	}
}

func TestSessionTTLClosesSession(t *testing.T) {
	cfg := testConfig()
	cfg.SessionTTL = 40 * time.Millisecond
	st := NewStore(cfg)
	defer st.Stop()

	s := st.Register(HostInfo{Hostname: "PC-01"})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := st.Get(s.ID)
		if !ok {
			t.Fatal("session disappeared from store")
		}
		if got.State == StateClosed {
			if got.CloseReason == "" {
				t.Fatal("closed session has empty close reason")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("session did not close after SessionTTL")
}

func TestCloseSession(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	s := st.Register(HostInfo{Hostname: "PC-01"})
	if err := st.Close(s.ID, "user-request"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, _ := st.Get(s.ID)
	if got.State != StateClosed || got.CloseReason != "user-request" {
		t.Fatalf("closed session = %+v", got)
	}
	if _, err := st.Approve(s.ID); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Approve(closed) = %v, want ErrSessionClosed", err)
	}
	if len(st.Pending()) != 0 || len(st.Active()) != 0 {
		t.Fatal("closed session still listed as pending/active")
	}
}

func TestAttachAgentMarksActive(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()
	s := st.Register(HostInfo{Hostname: "PC-01"})
	if _, err := st.Approve(s.ID); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if err := st.AttachAgent(s.ID, "ssh-ed25519 AAAA test"); err != nil {
		t.Fatalf("AttachAgent: %v", err)
	}
	got, _ := st.Get(s.ID)
	if got.State != StateActive || got.AgentPubkey != "ssh-ed25519 AAAA test" {
		t.Fatalf("session after attach = %+v", got)
	}
	active := st.Active()
	if len(active) != 1 || active[0].ID != s.ID {
		t.Fatalf("Active() = %+v", active)
	}
}

func TestIssueReconnect(t *testing.T) {
	cfg := testConfig()
	st := NewStore(cfg)
	defer st.Stop()
	s := st.Register(HostInfo{Hostname: "PC-01"})
	firstURL, err := st.Approve(s.ID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	firstToken := strings.TrimPrefix(firstURL, cfg.ExternalURL+"/r/")
	if _, err := st.ConsumeToken(firstToken); err != nil {
		t.Fatalf("first ConsumeToken: %v", err)
	}

	secondToken, err := st.IssueReconnect(s.ID)
	if err != nil {
		t.Fatalf("IssueReconnect: %v", err)
	}
	if secondToken == firstToken {
		t.Fatal("reconnect token reused the consumed token")
	}
	got, err := st.ConsumeToken(secondToken)
	if err != nil {
		t.Fatalf("ConsumeToken(reconnect): %v", err)
	}
	if got.ID != s.ID {
		t.Fatalf("reconnect token resolved to %q, want %q", got.ID, s.ID)
	}

	if err := st.Close(s.ID, "done"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := st.IssueReconnect(s.ID); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("IssueReconnect(closed) = %v, want ErrSessionClosed", err)
	}
}

func TestConcurrentRegister(t *testing.T) {
	st := NewStore(testConfig())
	defer st.Stop()

	const n = 100
	var wg sync.WaitGroup
	ids := make(chan string, n)
	codes := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := st.Register(HostInfo{Hostname: fmt.Sprintf("PC-%03d", i)})
			ids <- s.ID
			codes <- s.Code
		}(i)
	}
	wg.Wait()
	close(ids)
	close(codes)

	seenIDs := map[string]bool{}
	for id := range ids {
		if seenIDs[id] {
			t.Fatalf("duplicate session ID %q", id)
		}
		seenIDs[id] = true
	}
	seenCodes := map[string]bool{}
	for code := range codes {
		if seenCodes[code] {
			t.Fatalf("duplicate pairing code %q", code)
		}
		seenCodes[code] = true
	}
	if len(st.Pending()) != n {
		t.Fatalf("Pending() = %d sessions, want %d", len(st.Pending()), n)
	}
}
