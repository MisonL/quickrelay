package host

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

const testAgentPubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTTEST agent"

type fakeUI struct {
	codes []string
}

func (f *fakeUI) Show(code string) { f.codes = append(f.codes, code) }

func startRelay(t *testing.T) (*relay.Store, *httptest.Server) {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	})
	hand := relay.NewHandler(st, relay.HandlerConfig{ReconnectWindow: 200 * time.Millisecond})
	srv := httptest.NewServer(hand)
	t.Cleanup(func() {
		srv.Close()
		hand.Close()
		st.Stop()
	})
	return st, srv
}

func wsBase(srv *httptest.Server) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

func TestConnectRegistersAndShowsCode(t *testing.T) {
	st, srv := startRelay(t)
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	if len(ui.codes) != 1 {
		t.Fatalf("UI showed %d codes, want 1", len(ui.codes))
	}
	code := ui.codes[0]
	if len(code) != 7 || code[4] != '-' {
		t.Fatalf("shown pairing code %q is invalid", code)
	}
	if conn.Code() != code {
		t.Fatalf("Conn.Code() = %q, want %q", conn.Code(), code)
	}
	pending := st.Pending()
	if len(pending) != 1 {
		t.Fatalf("pending sessions = %d, want 1", len(pending))
	}
	if pending[0].Code != code {
		t.Fatalf("server code = %q, client code = %q", pending[0].Code, code)
	}
	if conn.SessionID() != pending[0].ID {
		t.Fatalf("session id mismatch: client %q server %q", conn.SessionID(), pending[0].ID)
	}
}

func TestWaitApprovedReturnsAgentPubkey(t *testing.T) {
	st, srv := startRelay(t)
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	remoteURL, err := st.Approve(conn.SessionID())
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	token := remoteURL[strings.LastIndex(remoteURL, "/")+1:]

	agentCtx, agentCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer agentCancel()
	agentWS, _, err := websocket.Dial(agentCtx, wsBase(srv)+"/ws/agent?token="+token, nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}
	defer agentWS.Close(websocket.StatusNormalClosure, "")
	agentPC := proto.NewConn(agentWS)
	if f, err := agentPC.ReadFrame(agentCtx); err != nil || f.Type != proto.FrameReady {
		t.Fatalf("agent ready frame = %+v, err %v", f, err)
	}
	hello, _ := json.Marshal(map[string]string{"pubkey": testAgentPubkey})
	if err := agentPC.WriteFrame(agentCtx, proto.Frame{Type: proto.FrameAgentHello, JSON: hello}); err != nil {
		t.Fatalf("agent-hello: %v", err)
	}

	pubkey, err := conn.WaitApproved(ctx)
	if err != nil {
		t.Fatalf("WaitApproved: %v", err)
	}
	if pubkey != testAgentPubkey {
		t.Fatalf("pubkey = %q, want %q", pubkey, testAgentPubkey)
	}
}

func TestContextCancelExitsCleanly(t *testing.T) {
	_, srv := startRelay(t)
	ui := &fakeUI{}
	ctx, cancel := context.WithCancel(context.Background())

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui})
	if err != nil {
		cancel()
		t.Fatalf("Connect: %v", err)
	}

	waitErr := make(chan error, 1)
	go func() {
		_, err := conn.WaitApproved(ctx)
		waitErr <- err
	}()

	cancel()
	select {
	case err := <-waitErr:
		if err == nil {
			t.Fatal("WaitApproved returned nil after cancel")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitApproved did not return after context cancel")
	}

	deadline := time.Now().Add(3 * time.Second)
	for conn.readerRunning() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if conn.readerRunning() {
		t.Fatal("reader goroutine still running after cancel")
	}

	before := runtime.NumGoroutine()
	conn.Close()
	time.Sleep(100 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("goroutines grew after Close: %d -> %d", before, after)
	}
}

func TestConnectRetriesThenFails(t *testing.T) {
	_, srv := startRelay(t)
	srv.Close() // force connection refused
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: &fakeUI{}})
	if err == nil {
		t.Fatal("Connect against a closed server returned nil error")
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("Connect retried too long: %v", time.Since(start))
	}
}
