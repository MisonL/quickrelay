package host

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

type fakeUI struct {
	mu       sync.Mutex
	codes    []string
	statuses []string
}

func (f *fakeUI) Show(code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes = append(f.codes, code)
}

func (f *fakeUI) ShowStatus(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, text)
}

func (f *fakeUI) snapshot() (codes, statuses []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.codes...), append([]string(nil), f.statuses...)
}

func startRelay(t *testing.T) (*relay.Store, *httptest.Server) {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	})
	hand := relay.NewHandler(st, nil)
	srv := httptest.NewServer(hand)
	t.Cleanup(func() {
		srv.Close()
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

	codes, _ := ui.snapshot()
	if len(codes) != 1 {
		t.Fatalf("UI showed %d codes, want 1", len(codes))
	}
	code := codes[0]
	if len(code) != 7 || code[4] != '-' {
		t.Fatalf("shown pairing code is invalid")
	}
	if conn.Code() != code {
		t.Fatal("Conn.Code() differs from the code shown in the UI")
	}
	pending := st.Pending()
	if len(pending) != 1 {
		t.Fatalf("pending sessions = %d, want 1", len(pending))
	}
	if pending[0].Code != code {
		t.Fatal("server and client pairing codes differ")
	}
	if conn.SessionID() != pending[0].ID {
		t.Fatalf("session id mismatch: client %q server %q", conn.SessionID(), pending[0].ID)
	}
	hostPubkey := pending[0].HostPubkey
	if !strings.HasPrefix(hostPubkey, "ssh-ed25519 ") {
		t.Fatalf("host key was not uploaded with hello: %q", hostPubkey)
	}
	if conn.HostPubkey() != hostPubkey {
		t.Fatalf("Conn.HostPubkey() = %q, session has %q", conn.HostPubkey(), hostPubkey)
	}
}

// connectAgent performs the v2 first-frame authentication and returns the
// relay's ready payload.
type hostReady struct {
	SessionID  string `json:"session_id"`
	HostPubkey string `json:"host_pubkey"`
	Deadline   string `json:"deadline"`
}

func connectAgent(t *testing.T, srv *httptest.Server, token, pubkey string) (*websocket.Conn, *proto.Dispatch, hostReady) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsBase(srv)+"/ws/agent", nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}
	fc := proto.NewFrameConn(ws)
	dispatch := proto.NewDispatch(fc)
	hello, _ := json.Marshal(map[string]string{"token": token, "pubkey": pubkey})
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAgentHello, JSON: hello}); err != nil {
		t.Fatalf("agent-hello: %v", err)
	}
	f, err := dispatch.ReadControl(ctx)
	if err != nil || f.Type != proto.FrameReady {
		t.Fatalf("agent ready frame = %+v, err %v", f, err)
	}
	var ready hostReady
	if err := json.Unmarshal(f.JSON, &ready); err != nil {
		t.Fatalf("decode ready: %v", err)
	}
	return ws, dispatch, ready
}

func TestWaitApprovedReturnsAgentPubkeyAndDeadline(t *testing.T) {
	st, srv := startRelay(t)
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	session, ok := st.Get(conn.SessionID())
	if !ok {
		t.Fatal("session missing")
	}
	token, err := st.Approve(conn.SessionID(), session.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_, _, ready := connectAgent(t, srv, token, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTTEST agent")
	if ready.HostPubkey != conn.HostPubkey() {
		t.Fatalf("ready host_pubkey = %q, want %q", ready.HostPubkey, conn.HostPubkey())
	}

	approval, err := conn.WaitApproved(ctx)
	if err != nil {
		t.Fatalf("WaitApproved: %v", err)
	}
	if approval.Pubkey != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTTEST agent" {
		t.Fatalf("approved pubkey = %q", approval.Pubkey)
	}
	if approval.Deadline.IsZero() || time.Until(approval.Deadline) > time.Minute {
		t.Fatalf("approved deadline = %v, want within the session TTL", approval.Deadline)
	}
}

func TestWaitApprovedFailsWhenRelayCloses(t *testing.T) {
	st, srv := startRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	if err := st.Close(conn.SessionID(), "operator-cancelled"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, err = conn.WaitApproved(ctx)
	if err == nil || !strings.Contains(err.Error(), "operator-cancelled") {
		t.Fatalf("WaitApproved after close = %v, want the close reason", err)
	}
}

func TestContextCancelExitsCleanly(t *testing.T) {
	_, srv := startRelay(t)
	ctx, cancel := context.WithCancel(context.Background())

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: &fakeUI{}})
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
	conn.Close()
}

func TestConnectWakeBudget(t *testing.T) {
	_, srv := startRelay(t)
	srv.Close() // force connection refused
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui, WakeBudget: 600 * time.Millisecond})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Connect against a closed server returned nil error")
	}
	if !strings.Contains(err.Error(), "服务端在") {
		t.Fatalf("wake-budget error = %v, want an explicit wake-up message", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Connect retried past its budget: %v", elapsed)
	}
	_, statuses := ui.snapshot()
	if len(statuses) == 0 {
		t.Fatal("UI never reported a wake-up attempt")
	}
	if !strings.Contains(statuses[0], "服务端唤醒中") {
		t.Fatalf("wake-up status = %q", statuses[0])
	}
}

func TestConnectRequiresServerURL(t *testing.T) {
	old := DefaultServerURL
	DefaultServerURL = ""
	t.Cleanup(func() { DefaultServerURL = old })

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := Connect(ctx, Config{})
	if err == nil || !strings.Contains(err.Error(), "server URL") {
		t.Fatalf("Connect without any server URL = %v, want a build-configuration error", err)
	}
}

func TestConnectUsesBakedServerURL(t *testing.T) {
	_, srv := startRelay(t)
	old := DefaultServerURL
	DefaultServerURL = srv.URL
	t.Cleanup(func() { DefaultServerURL = old })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Connect(ctx, Config{})
	if err != nil {
		t.Fatalf("Connect with baked DefaultServerURL: %v", err)
	}
	defer conn.Close()
	if conn.Code() == "" {
		t.Fatal("baked-server connection has no pairing code")
	}
}

// TestQueueAckAppliesBackpressure covers a full ack buffer: an acknowledgement
// must wait for room instead of being dropped, because a dropped start/result
// ack would pause the session for a reason the relay never caused.
func TestQueueAckAppliesBackpressure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &Conn{acks: make(chan Ack, 1), ctx: ctx}

	conn.queueAck(Ack{Kind: "file", ID: 1, Phase: "start"})
	delivered := make(chan struct{})
	go func() {
		conn.queueAck(Ack{Kind: "file", ID: 2, Phase: "result"})
		close(delivered)
	}()
	select {
	case <-delivered:
		t.Fatal("second ack was not blocked by the full buffer")
	case <-time.After(50 * time.Millisecond):
	}
	if got := <-conn.acks; got.ID != 1 {
		t.Fatalf("first buffered ack = %+v", got)
	}
	select {
	case <-delivered:
	case <-time.After(time.Second):
		t.Fatal("blocked ack was not released after room appeared")
	}
	if got := <-conn.acks; got.ID != 2 {
		t.Fatalf("second buffered ack = %+v", got)
	}
}

// TestQueueAckUnblocksWhenSessionEnds keeps a dead session from wedging the
// frame reader on a full ack buffer.
func TestQueueAckUnblocksWhenSessionEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := &Conn{acks: make(chan Ack, 1), ctx: ctx}
	conn.queueAck(Ack{ID: 1})

	done := make(chan struct{})
	go func() {
		conn.queueAck(Ack{ID: 2})
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("queueAck stayed blocked after the connection context ended")
	}
}
