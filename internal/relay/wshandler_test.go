package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
)

const (
	wsHostPubkey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEY ws-host"
	wsAgentPubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAGENTKEY ws-agent"
)

type wsPair struct {
	ws       *websocket.Conn
	fc       proto.FrameConn
	dispatch *proto.Dispatch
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
	fc := proto.NewFrameConn(ws)
	dispatch := proto.NewDispatch(fc)
	return wsPair{ws: ws, fc: fc, dispatch: dispatch}
}

func (p wsPair) close() {
	_ = p.dispatch.Close()
	_ = p.ws.Close(websocket.StatusNormalClosure, "")
}

func readFrame(t *testing.T, p wsPair) proto.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	f, err := p.dispatch.ReadControl(ctx)
	if err != nil {
		t.Fatalf("ReadControl: %v", err)
	}
	return f
}

func readStream(t *testing.T, p wsPair, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	type result struct {
		read int
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		read, err := p.dispatch.Stream().Read(buf)
		ch <- result{read, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("stream read: %v", res.err)
		}
		return buf[:res.read]
	case <-time.After(3 * time.Second):
		t.Fatalf("stream read of %d bytes timed out", n)
		return nil
	}
}

func writeFrame(t *testing.T, fc proto.FrameConn, f proto.Frame) {
	t.Helper()
	if err := fc.WriteFrame(context.Background(), f); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
}

func writeJSON(t *testing.T, fc proto.FrameConn, typ string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", typ, err)
	}
	writeFrame(t, fc, proto.Frame{Type: typ, JSON: raw})
}

type testRig struct {
	store   *Store
	srv     *httptest.Server
	audit   *fakeAudit
	maxAuth int
}

type fakeAudit struct {
	mu         sync.Mutex
	starts     []cmdAuditPayload
	results    []cmdAuditPayload
	unknown    []uint64
	failStart  bool
	failResult bool
}

func (a *fakeAudit) counts() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.starts), len(a.results)
}

func (a *fakeAudit) unknownIDs() []uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]uint64(nil), a.unknown...)
}

func (a *fakeAudit) setFailStart(fail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failStart = fail
}

func (a *fakeAudit) setFailResult(fail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failResult = fail
}

func (a *fakeAudit) RecordCommandStart(sessionID string, payload json.RawMessage) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failStart {
		return fmt.Errorf("audit unavailable")
	}
	var cmd cmdAuditPayload
	_ = json.Unmarshal(payload, &cmd)
	a.starts = append(a.starts, cmd)
	return nil
}

func (a *fakeAudit) RecordCommandResult(sessionID string, payload json.RawMessage) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failResult {
		return fmt.Errorf("audit result unavailable")
	}
	var cmd cmdAuditPayload
	_ = json.Unmarshal(payload, &cmd)
	a.results = append(a.results, cmd)
	return nil
}

func (a *fakeAudit) RecordCommandUnknown(sessionID string, commandID uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.unknown = append(a.unknown, commandID)
}

func newTestRig(t *testing.T) *testRig {
	t.Helper()
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	audit := &fakeAudit{}
	mux := NewHandlerConfig(st, HandlerConfig{Audit: audit})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return &testRig{store: st, srv: srv, audit: audit, maxAuth: DefaultAuthBurst}
}

type helloPayload struct {
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Version    string `json:"version"`
	HostPubkey string `json:"host_pubkey"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// registerHost dials /ws/host, sends hello with a host public key and reads
// the registered frame.
func (r *testRig) registerHost(t *testing.T, pubkey string) (wsPair, registeredPayload) {
	t.Helper()
	host := dialWS(t, wsURL(r.srv, "/ws/host"))
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: pubkey,
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want %q (%+v)", f.Type, proto.FrameRegistered, f)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	return host, reg
}

// connectAgent dials /ws/agent and authenticates with the first frame.
func (r *testRig) connectAgent(t *testing.T, token string) (wsPair, readyPayload) {
	t.Helper()
	agent := dialWS(t, wsURL(r.srv, "/ws/agent"))
	writeJSON(t, agent.fc, proto.FrameAgentHello, map[string]string{"token": token, "pubkey": wsAgentPubkey})
	f := readFrame(t, agent)
	if f.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want ready (%+v)", f.Type, f)
	}
	var ready readyPayload
	if err := json.Unmarshal(f.JSON, &ready); err != nil {
		t.Fatalf("decode ready: %v", err)
	}
	return agent, ready
}

func (r *testRig) approve(t *testing.T, reg registeredPayload) string {
	t.Helper()
	sess, ok := r.store.Get(reg.SessionID)
	if !ok {
		t.Fatal("session missing from store")
	}
	token, err := r.store.Approve(reg.SessionID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	return token
}

func TestHostAgentBridgeFlow(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	if !validCode(reg.Code) {
		t.Fatalf("registered code %q invalid", reg.Code)
	}
	sess, _ := rig.store.Get(reg.SessionID)
	if sess.HostPubkey != wsHostPubkey {
		t.Fatalf("session host pubkey = %q", sess.HostPubkey)
	}

	token := rig.approve(t, reg)
	agent, ready := rig.connectAgent(t, token)
	defer agent.close()
	if ready.HostPubkey != wsHostPubkey {
		t.Fatalf("ready host_pubkey = %q, want %q", ready.HostPubkey, wsHostPubkey)
	}
	if ready.SessionID != reg.SessionID {
		t.Fatalf("ready session = %q, want %q", ready.SessionID, reg.SessionID)
	}

	f := readFrame(t, host)
	if f.Type != proto.FrameAgentPubkey {
		t.Fatalf("host got %q, want agent-pubkey", f.Type)
	}
	var pk pubkeyPayload
	if err := json.Unmarshal(f.JSON, &pk); err != nil || pk.Pubkey != wsAgentPubkey {
		t.Fatalf("agent-pubkey payload = %+v, err %v", pk, err)
	}
	if pk.Deadline == "" {
		t.Fatal("agent-pubkey carries no session deadline")
	}

	payload := []byte{0x00, 0x01, 0xff, 'S', 'S', 'H'}
	writeFrame(t, agent.fc, proto.Frame{Type: proto.FrameData, Binary: payload})
	if got := readStream(t, host, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("host received %v", got)
	}
	back := []byte("host-to-agent bytes")
	writeFrame(t, host.fc, proto.Frame{Type: proto.FrameData, Binary: back})
	if got := readStream(t, agent, len(back)); !bytes.Equal(got, back) {
		t.Fatalf("agent received %v", got)
	}
}

func TestAgentTokenReplayRejected(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	replay := dialWS(t, wsURL(rig.srv, "/ws/agent"))
	defer replay.close()
	writeJSON(t, replay.fc, proto.FrameAgentHello, map[string]string{"token": token, "pubkey": wsAgentPubkey})
	f := readFrame(t, replay)
	if f.Type != proto.FrameClose {
		t.Fatalf("replay got %q, want close", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "token-used" {
		t.Fatalf("replay close = %+v, err %v", cp, err)
	}
}

func TestAgentWithoutHostRejected(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	token := rig.approve(t, reg)
	host.close() // host gone: session closes immediately

	agent := dialWS(t, wsURL(rig.srv, "/ws/agent"))
	defer agent.close()
	writeJSON(t, agent.fc, proto.FrameAgentHello, map[string]string{"token": token, "pubkey": wsAgentPubkey})
	f := readFrame(t, agent)
	if f.Type != proto.FrameClose {
		t.Fatalf("agent got %q, want close", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason == "" {
		t.Fatalf("close frame = %+v, err %v", cp, err)
	}
	got, _ := rig.store.Get(reg.SessionID)
	if got.State != StateClosed {
		t.Fatalf("session state = %q, want closed", got.State)
	}
}

func TestHostDisconnectTearsDownAgent(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	host.close()

	f := readFrame(t, agent)
	if f.Type != proto.FrameClose {
		t.Fatalf("agent got %q after host drop, want close", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "host-lost" {
		t.Fatalf("agent close = %+v, err %v", cp, err)
	}
	got, _ := rig.store.Get(reg.SessionID)
	if got.State != StateClosed || got.CloseReason != "host-lost" {
		t.Fatalf("session = %+v", got)
	}
}

func TestAgentDisconnectTearsDownHost(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	_ = readFrame(t, host)

	agent.close()

	f := readFrame(t, host)
	if f.Type != proto.FrameClose {
		t.Fatalf("host got %q after agent drop, want close", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "agent-lost" {
		t.Fatalf("host close = %+v, err %v", cp, err)
	}
}

func TestAuditTwoPhaseAck(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "start", ID: 7, Text: "echo hi"})
	f := readFrame(t, host)
	if f.Type != proto.FrameAck {
		t.Fatalf("host got %q, want ack", f.Type)
	}
	var ack ackPayload
	if err := json.Unmarshal(f.JSON, &ack); err != nil || ack.ID != 7 {
		t.Fatalf("ack = %+v, err %v", ack, err)
	}

	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "result", ID: 7, Exit: 0})
	f = readFrame(t, host)
	if f.Type != proto.FrameAck {
		t.Fatalf("host got %q after result, want ack", f.Type)
	}
	var resultAck ackPayload
	if err := json.Unmarshal(f.JSON, &resultAck); err != nil || resultAck.ID != 7 || resultAck.Phase != "result" {
		t.Fatalf("result ack = %+v, err %v", resultAck, err)
	}
	starts, results := rig.audit.counts()
	if starts != 1 || results != 1 {
		t.Fatalf("audit starts=%d results=%d", starts, results)
	}
}

func TestAuditWriteFailureWithholdsAck(t *testing.T) {
	rig := newTestRig(t)
	rig.audit.setFailStart(true)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "start", ID: 3, Text: "echo hi"})
	f := readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("host got %q after audit failure, want cmd-error", f.Type)
	}
	var cmdErr map[string]string
	if err := json.Unmarshal(f.JSON, &cmdErr); err != nil || cmdErr["reason"] == "" {
		t.Fatalf("cmd-error payload = %+v, err %v", cmdErr, err)
	}
}

func TestAuditResultFailureWithholdsAck(t *testing.T) {
	rig := newTestRig(t)
	rig.audit.setFailResult(true)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "start", ID: 4, Text: "echo hi"})
	if f := readFrame(t, host); f.Type != proto.FrameAck {
		t.Fatalf("start got %q, want ack", f.Type)
	}
	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "result", ID: 4, Exit: 0})
	f := readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("host got %q after a failed result write, want cmd-error", f.Type)
	}
}

func TestAuditUnknownOnDisconnect(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "start", ID: 11, Text: "sleep 60"})
	_ = readFrame(t, host) // ack
	host.close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if ids := rig.audit.unknownIDs(); len(ids) > 0 {
			if ids[0] != 11 {
				t.Fatalf("unknown ids = %v, want 11", ids)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("interrupted command was not recorded as unknown")
}

func TestAgentAuthRateLimit(t *testing.T) {
	rig := newTestRig(t)
	for i := 0; i < rig.maxAuth; i++ {
		pair := dialWS(t, wsURL(rig.srv, "/ws/agent"))
		writeJSON(t, pair.fc, proto.FrameAgentHello, map[string]string{"token": fmt.Sprintf("bogus-%d", i), "pubkey": wsAgentPubkey})
		f := readFrame(t, pair)
		if f.Type != proto.FrameClose {
			t.Fatalf("invalid token %d got %q, want close", i, f.Type)
		}
		pair.close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, wsURL(rig.srv, "/ws/agent"), nil)
	if ws != nil {
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}
	if err == nil {
		t.Fatal("dial after auth failure budget succeeded")
	}
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %+v, want 429", resp)
	}
}

func TestRegistrationLimits(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:     time.Minute,
		TokenTTL:       time.Minute,
		RegisterBurst:  2,
		RegisterRefill: time.Minute,
		MaxPending:     10,
	})
	mux := NewHandlerConfig(st, HandlerConfig{})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { srv.Close(); st.Stop() })

	for i := 0; i < 2; i++ {
		host := dialWS(t, wsURL(srv, "/ws/host"))
		writeJSON(t, host.fc, proto.FrameHello, helloPayload{Hostname: "PC", HostPubkey: wsHostPubkey})
		if f := readFrame(t, host); f.Type != proto.FrameRegistered {
			t.Fatalf("registration %d got %q", i, f.Type)
		}
		host.close()
	}
	third := dialWS(t, wsURL(srv, "/ws/host"))
	defer third.close()
	writeJSON(t, third.fc, proto.FrameHello, helloPayload{Hostname: "PC", HostPubkey: wsHostPubkey})
	f := readFrame(t, third)
	if f.Type != proto.FrameClose {
		t.Fatalf("over-limit registration got %q, want close", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "rate-limited" {
		t.Fatalf("close = %+v, err %v", cp, err)
	}
}

func TestPendingCapEnforced(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		RegisterBurst: 100,
		MaxPending:    1,
	})
	mux := NewHandlerConfig(st, HandlerConfig{})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { srv.Close(); st.Stop() })

	first := dialWS(t, wsURL(srv, "/ws/host"))
	defer first.close()
	writeJSON(t, first.fc, proto.FrameHello, helloPayload{Hostname: "PC", HostPubkey: wsHostPubkey})
	if f := readFrame(t, first); f.Type != proto.FrameRegistered {
		t.Fatalf("first registration got %q", f.Type)
	}
	second := dialWS(t, wsURL(srv, "/ws/host"))
	defer second.close()
	writeJSON(t, second.fc, proto.FrameHello, helloPayload{Hostname: "PC2", HostPubkey: wsHostPubkey})
	f := readFrame(t, second)
	var cp closePayload
	if f.Type != proto.FrameClose || json.Unmarshal(f.JSON, &cp) != nil || cp.Reason != "too-many-pending" {
		t.Fatalf("over-cap registration frame = %+v", f)
	}
}
