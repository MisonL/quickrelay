package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
)

const testPubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEY quickrelay-test"

type wsPair struct {
	ws *websocket.Conn
	pc *proto.Conn
}

func wsURL(srv *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + path
}

func dialWS(t *testing.T, url string) wsPair {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	return wsPair{ws: ws, pc: proto.NewConn(ws)}
}

func (p wsPair) close() {
	_ = p.ws.Close(websocket.StatusNormalClosure, "")
}

func readFrame(t *testing.T, pc *proto.Conn) proto.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	f, err := pc.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	return f
}

func writeFrame(t *testing.T, pc *proto.Conn, f proto.Frame) {
	t.Helper()
	if err := pc.WriteFrame(context.Background(), f); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
}

func writeJSON(t *testing.T, pc *proto.Conn, typ string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", typ, err)
	}
	writeFrame(t, pc, proto.Frame{Type: typ, JSON: raw})
}

type testRig struct {
	store *Store
	hand  *Handler
	srv   *httptest.Server
}

func newTestRig(t *testing.T, reconnectWindow time.Duration) *testRig {
	t.Helper()
	st := NewStore(Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	})
	hand := NewHandler(st, HandlerConfig{
		ReconnectWindow:  reconnectWindow,
		RateLimitWindow:  time.Minute,
		MaxInvalidTokens: 10,
	})
	srv := httptest.NewServer(hand)
	t.Cleanup(func() {
		srv.Close()
		hand.Close()
		st.Stop()
	})
	return &testRig{store: st, hand: hand, srv: srv}
}

func (r *testRig) tokenFromURL(t *testing.T, remoteURL string) string {
	t.Helper()
	token, ok := strings.CutPrefix(remoteURL, "https://relay.example.test/r/")
	if !ok || token == "" {
		t.Fatalf("unexpected remote URL %q", remoteURL)
	}
	return token
}

type closePayload struct {
	Reason string `json:"reason"`
}

// registerHost dials /ws/host, sends hello and returns the peer plus the
// registered payload.
func (r *testRig) registerHost(t *testing.T) (wsPair, registeredPayload) {
	t.Helper()
	host := dialWS(t, wsURL(r.srv, "/ws/host"))
	writeJSON(t, host.pc, proto.FrameHello, helloPayload{Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test"})
	f := readFrame(t, host.pc)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want %q", f.Type, proto.FrameRegistered)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	return host, reg
}

// connectAgent dials /ws/agent with token, reads ready and sends agent-hello.
func (r *testRig) connectAgent(t *testing.T, token string) wsPair {
	t.Helper()
	agent := dialWS(t, wsURL(r.srv, "/ws/agent?token="+token))
	f := readFrame(t, agent.pc)
	if f.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want %q (frame %+v)", f.Type, proto.FrameReady, f)
	}
	writeJSON(t, agent.pc, proto.FrameAgentHello, pubkeyPayload{Pubkey: testPubkey})
	return agent
}

func TestHostAgentBridgeFlow(t *testing.T) {
	rig := newTestRig(t, 200*time.Millisecond)
	host, reg := rig.registerHost(t)
	defer host.close()
	if !validCode(reg.Code) {
		t.Fatalf("registered code %q is invalid", reg.Code)
	}
	sess, ok := rig.store.Get(reg.SessionID)
	if !ok || sess.Code != reg.Code {
		t.Fatalf("store session mismatch: %+v", sess)
	}

	remoteURL, err := rig.store.Approve(reg.SessionID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	agent := rig.connectAgent(t, rig.tokenFromURL(t, remoteURL))
	defer agent.close()

	f := readFrame(t, host.pc)
	if f.Type != proto.FrameAgentPubkey {
		t.Fatalf("host got %q, want %q", f.Type, proto.FrameAgentPubkey)
	}
	var pk pubkeyPayload
	if err := json.Unmarshal(f.JSON, &pk); err != nil || pk.Pubkey != testPubkey {
		t.Fatalf("agent-pubkey payload = %+v, err %v", pk, err)
	}

	payload := []byte{0x00, 0x01, 0x02, 'S', 'S', 'H', 0xff}
	writeFrame(t, agent.pc, proto.Frame{Binary: payload})
	got := readFrame(t, host.pc)
	if got.Type != proto.FrameData || !bytes.Equal(got.Binary, payload) {
		t.Fatalf("host received %+v, want binary %v", got, payload)
	}

	back := []byte("host-to-agent bytes")
	writeFrame(t, host.pc, proto.Frame{Binary: back})
	got = readFrame(t, agent.pc)
	if got.Type != proto.FrameData || !bytes.Equal(got.Binary, back) {
		t.Fatalf("agent received %+v, want binary %q", got, back)
	}
}

func TestTokenReplayRejected(t *testing.T) {
	rig := newTestRig(t, 200*time.Millisecond)
	host, reg := rig.registerHost(t)
	defer host.close()
	remoteURL, err := rig.store.Approve(reg.SessionID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	token := rig.tokenFromURL(t, remoteURL)
	agent := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host.pc)

	replay := dialWS(t, wsURL(rig.srv, "/ws/agent?token="+token))
	defer replay.close()
	f := readFrame(t, replay.pc)
	if f.Type != proto.FrameClose {
		t.Fatalf("replay got %q, want %q", f.Type, proto.FrameClose)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason == "" {
		t.Fatalf("replay close frame = %+v, err %v; want non-empty reason", cp, err)
	}
	if cp.Reason != "token-used" {
		t.Fatalf("replay close reason = %q, want token-used", cp.Reason)
	}
}

func TestHostReconnectWithinWindow(t *testing.T) {
	rig := newTestRig(t, 200*time.Millisecond)
	host, reg := rig.registerHost(t)
	remoteURL, err := rig.store.Approve(reg.SessionID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	agent := rig.connectAgent(t, rig.tokenFromURL(t, remoteURL))
	defer agent.close()
	_ = readFrame(t, host.pc) // agent-pubkey

	host.close()

	f := readFrame(t, agent.pc)
	if f.Type != proto.FrameClose {
		t.Fatalf("agent got %q after host drop, want %q", f.Type, proto.FrameClose)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "host-lost" {
		t.Fatalf("agent close frame = %+v, err %v; want host-lost", cp, err)
	}

	reconnectToken, err := rig.store.IssueReconnect(reg.SessionID)
	if err != nil {
		t.Fatalf("IssueReconnect: %v", err)
	}
	agent2 := rig.connectAgent(t, reconnectToken)
	defer agent2.close()

	host2 := dialWS(t, wsURL(rig.srv, "/ws/host"))
	defer host2.close()
	writeJSON(t, host2.pc, proto.FrameHello, helloPayload{Hostname: "PC-TEST", SessionID: reg.SessionID})
	f = readFrame(t, host2.pc)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("resumed host got %q, want %q", f.Type, proto.FrameRegistered)
	}
	f = readFrame(t, host2.pc)
	if f.Type != proto.FrameAgentPubkey {
		t.Fatalf("resumed host got %q, want %q", f.Type, proto.FrameAgentPubkey)
	}

	payload := []byte("after-reconnect")
	writeFrame(t, agent2.pc, proto.Frame{Binary: payload})
	got := readFrame(t, host2.pc)
	if !bytes.Equal(got.Binary, payload) {
		t.Fatalf("resumed bridge bytes = %v, want %q", got.Binary, payload)
	}
}

func TestHostLostWindowExpiry(t *testing.T) {
	rig := newTestRig(t, 150*time.Millisecond)
	host, reg := rig.registerHost(t)
	remoteURL, err := rig.store.Approve(reg.SessionID)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	agent := rig.connectAgent(t, rig.tokenFromURL(t, remoteURL))
	defer agent.close()
	_ = readFrame(t, host.pc)
	host.close()
	_ = readFrame(t, agent.pc) // host-lost close frame

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess, ok := rig.store.Get(reg.SessionID)
		if ok && sess.State == StateClosed {
			if sess.CloseReason != "host-lost" {
				t.Fatalf("close reason = %q, want host-lost", sess.CloseReason)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("session did not close after reconnect window expired")
}

func TestRateLimitInvalidTokens(t *testing.T) {
	rig := newTestRig(t, 200*time.Millisecond)
	for i := 0; i < 10; i++ {
		pair := dialWS(t, wsURL(rig.srv, fmt.Sprintf("/ws/agent?token=bogus-%d", i)))
		f := readFrame(t, pair.pc)
		if f.Type != proto.FrameClose {
			t.Fatalf("invalid token %d got %q, want close frame", i, f.Type)
		}
		pair.close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, wsURL(rig.srv, "/ws/agent?token=bogus-final"), nil)
	if ws != nil {
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}
	if err == nil {
		t.Fatal("dial after 10 invalid tokens succeeded, want 429")
	}
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status after rate limit = %+v, want 429", resp)
	}
}

func TestMissingTokenRejected(t *testing.T) {
	rig := newTestRig(t, 200*time.Millisecond)
	pair := dialWS(t, wsURL(rig.srv, "/ws/agent"))
	defer pair.close()
	f := readFrame(t, pair.pc)
	if f.Type != proto.FrameClose {
		t.Fatalf("missing token got %q, want close frame", f.Type)
	}
}
