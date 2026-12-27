package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/testproc"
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
	handler *Handler
	maxAuth int
}

type fakeAudit struct {
	mu           sync.Mutex
	starts       []auditPayload
	results      []auditPayload
	unknown      []uint64
	fileStarts   []auditPayload
	fileResults  []auditPayload
	fileUnknown  []uint64
	failStart    bool
	failResult   bool
	failFile     bool
	startGate    chan struct{}
	startEntered chan struct{}
	// sessionGates holds per-session start blockers from blockStartFor, so a
	// test can hold one session's durable write in flight while another
	// session's audit path must keep moving.
	sessionGates map[string]*startBlock
}

// startBlock is one held start write: entered is signalled when the record
// reaches the sink, and the record waits for gate to close.
type startBlock struct {
	entered chan struct{}
	gate    chan struct{}
}

// blockStart makes the next start record signal entry and then wait until
// release is called, so a test can close the session while the write is in
// flight.
func (a *fakeAudit) blockStart() (entered <-chan struct{}, release func()) {
	enteredCh := make(chan struct{}, 1)
	gate := make(chan struct{})
	a.mu.Lock()
	a.startEntered, a.startGate = enteredCh, gate
	a.mu.Unlock()
	var once sync.Once
	return enteredCh, func() { once.Do(func() { close(gate) }) }
}

// blockStartFor is blockStart limited to one session: other sessions' start
// records keep passing through.
func (a *fakeAudit) blockStartFor(sessionID string) (entered <-chan struct{}, release func()) {
	sb := &startBlock{entered: make(chan struct{}, 1), gate: make(chan struct{})}
	a.mu.Lock()
	if a.sessionGates == nil {
		a.sessionGates = make(map[string]*startBlock)
	}
	a.sessionGates[sessionID] = sb
	a.mu.Unlock()
	var once sync.Once
	return sb.entered, func() { once.Do(func() { close(sb.gate) }) }
}

func (a *fakeAudit) waitStartGate(sessionID string) {
	a.mu.Lock()
	entered := a.startEntered
	gate := a.startGate
	sb := a.sessionGates[sessionID]
	a.mu.Unlock()
	if sb != nil {
		select {
		case sb.entered <- struct{}{}:
		default:
		}
		<-sb.gate
		return
	}
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if gate != nil {
		<-gate
	}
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
	a.waitStartGate(sessionID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failStart {
		return fmt.Errorf("audit unavailable")
	}
	var cmd auditPayload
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
	var cmd auditPayload
	_ = json.Unmarshal(payload, &cmd)
	a.results = append(a.results, cmd)
	return nil
}

func (a *fakeAudit) RecordCommandUnknown(sessionID string, commandID uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.unknown = append(a.unknown, commandID)
	return nil
}

func (a *fakeAudit) RecordFileStart(sessionID string, payload json.RawMessage) error {
	a.waitStartGate(sessionID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failFile {
		return fmt.Errorf("file audit unavailable")
	}
	var f auditPayload
	_ = json.Unmarshal(payload, &f)
	a.fileStarts = append(a.fileStarts, f)
	return nil
}

func (a *fakeAudit) RecordFileResult(sessionID string, payload json.RawMessage) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failFile {
		return fmt.Errorf("file audit result unavailable")
	}
	var f auditPayload
	_ = json.Unmarshal(payload, &f)
	a.fileResults = append(a.fileResults, f)
	return nil
}

func (a *fakeAudit) RecordFileUnknown(sessionID string, fileID uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fileUnknown = append(a.fileUnknown, fileID)
	return nil
}

func (a *fakeAudit) fileCounts() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.fileStarts), len(a.fileResults)
}

func (a *fakeAudit) fileUnknownIDs() []uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]uint64(nil), a.fileUnknown...)
}

func (a *fakeAudit) setFailFile(fail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failFile = fail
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
	handler, mux := newHandler(st, HandlerConfig{Audit: audit})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return &testRig{store: st, srv: srv, audit: audit, handler: handler, maxAuth: DefaultAuthBurst}
}

type helloPayload struct {
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Version      string   `json:"version"`
	HostPubkey   string   `json:"host_pubkey"`
	Capabilities []string `json:"capabilities,omitempty"`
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
		Capabilities: []string{proto.CapabilityPong},
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want %q (frame_len=%d)", f.Type, proto.FrameRegistered, len(f.JSON))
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
	writeJSON(t, agent.fc, proto.FrameAgentHello, struct {
		Token        string   `json:"token"`
		Pubkey       string   `json:"pubkey"`
		Capabilities []string `json:"capabilities,omitempty"`
	}{Token: token, Pubkey: wsAgentPubkey, Capabilities: []string{proto.CapabilityPong}})
	f := readFrame(t, agent)
	if f.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want ready (frame_len=%d)", f.Type, len(f.JSON))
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

func TestOversizedHelloRejected(t *testing.T) {
	rig := newTestRig(t)
	host := dialWS(t, wsURL(rig.srv, "/ws/host"))
	defer host.close()
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname:   strings.Repeat("x", maxHostnameLen+1),
		OS:         "windows",
		Arch:       "amd64",
		HostPubkey: wsHostPubkey,
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameClose {
		t.Fatalf("oversized hello got %q, want close", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil {
		t.Fatalf("decode close: %v", err)
	}
	if cp.Reason != "protocol-error: hostname too long" {
		t.Fatalf("close reason = %q, want protocol-error: hostname too long", cp.Reason)
	}
	if got := len(rig.store.Pending()); got != 0 {
		t.Fatalf("oversized hello registered %d pending sessions, want 0", got)
	}
}

func TestHelloAtFieldLimitAccepted(t *testing.T) {
	rig := newTestRig(t)
	host := dialWS(t, wsURL(rig.srv, "/ws/host"))
	defer host.close()
	hostname := strings.Repeat("中", 42) + "ab"
	if len(hostname) != maxHostnameLen {
		t.Fatalf("fixture hostname length = %d, want %d bytes", len(hostname), maxHostnameLen)
	}
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname:   hostname,
		OS:         "windows",
		Arch:       "amd64",
		Version:    "test",
		HostPubkey: wsHostPubkey,
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("at-limit hello got %q, want registered", f.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	sess, ok := rig.store.Get(reg.SessionID)
	if !ok {
		t.Fatal("at-limit hello did not register a session")
	}
	if sess.Hostname != hostname {
		t.Fatalf("stored hostname = %q, want %q", sess.Hostname, hostname)
	}
}

func TestHostAgentBridgeFlow(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	if !validCode(reg.Code) {
		t.Fatalf("registered code is invalid")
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
	host.close() // host gone: the relay closes the session once it observes the drop

	// host.close() only tears down the client side of the socket. The relay
	// observes the host's departure asynchronously (its read loop wakes up and
	// closes the session), so connecting an agent right after host.close()
	// races that observation: while the session still looks alive the relay
	// admits the agent. Wait for the observable state — the session recorded
	// as closed — before connecting, so the rejection below is deterministic
	// instead of a race against the relay's read loop.
	waitSessionClosed(t, rig.store, reg.SessionID, 0)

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

// TestAgentRacingHostDepartureIsTornDown pins the product behaviour of the
// window TestAgentWithoutHostRejected no longer races: an agent that arrives
// while the relay has not yet observed the host's departure may be admitted,
// but it is never left connected — the relay tears the session down as soon
// as it sees the host is gone, and the agent gets a close frame.
//
// The test tolerates either order (rejected outright, or admitted and then
// torn down) because which one happens depends on how quickly the relay's
// read loop wakes up. What it pins is the outcome that matters: the agent
// always ends up closed and the session always ends closed.
func TestAgentRacingHostDepartureIsTornDown(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	token := rig.approve(t, reg)
	host.close()

	agent := dialWS(t, wsURL(rig.srv, "/ws/agent"))
	defer agent.close()
	writeJSON(t, agent.fc, proto.FrameAgentHello, map[string]string{"token": token, "pubkey": wsAgentPubkey})

	// Read control frames until the close arrives. The agent may see "ready"
	// first when it won the race against the relay's read loop.
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Until(deadline))
		f, err := agent.dispatch.ReadControl(ctx)
		cancel()
		if err != nil {
			t.Fatalf("agent was left without a close frame: %v", err)
		}
		if f.Type == proto.FrameClose {
			break
		}
		if f.Type != proto.FrameReady {
			t.Fatalf("agent got %q, want ready or close", f.Type)
		}
		if time.Now().After(deadline) {
			t.Fatal("agent was not closed after the host departed")
		}
	}

	// The close frame and the session record are published by different
	// goroutines, so wait for the record instead of asserting on it right
	// after the frame arrives.
	sess := waitSessionClosed(t, rig.store, reg.SessionID, 0)
	if sess.CloseReason == "" {
		t.Fatal("closed session carries no close reason")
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
		t.Fatalf("session state=%q reason=%q, want closed/host-lost", got.State, got.CloseReason)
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

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 7, Text: "echo hi"})
	f := readFrame(t, host)
	if f.Type != proto.FrameAck {
		t.Fatalf("host got %q, want ack", f.Type)
	}
	var ack ackPayload
	if err := json.Unmarshal(f.JSON, &ack); err != nil || ack.ID != 7 {
		t.Fatalf("ack = %+v, err %v", ack, err)
	}

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "result", ID: 7, Exit: 0})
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

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 3, Text: "echo hi"})
	f := readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("host got %q after audit failure, want cmd-error", f.Type)
	}
	var cmdErr map[string]string
	if err := json.Unmarshal(f.JSON, &cmdErr); err != nil || cmdErr["reason"] == "" {
		t.Fatalf("cmd-error payload = %+v, err %v", cmdErr, err)
	}
}

// TestNilAuditSinkRefusesFrames pins the fail-closed contract for a handler
// built without an audit sink: an audit start frame gets a cmd-error
// (audit-unavailable) and no ack, so an unaudited command cannot run, instead
// of the record being acknowledged without being persisted.
func TestNilAuditSinkRefusesFrames(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	defer st.Stop()
	_, mux := newHandler(st, HandlerConfig{})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rig := &testRig{store: st, srv: srv}
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 5, Text: "echo hi"})
	f := readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("nil audit sink start got %q, want cmd-error (no ack without persistence)", f.Type)
	}
	var cmdErr map[string]string
	if err := json.Unmarshal(f.JSON, &cmdErr); err != nil || cmdErr["reason"] != "audit-unavailable" {
		t.Fatalf("cmd-error payload = %+v (err %v), want reason audit-unavailable", cmdErr, err)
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

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 4, Text: "echo hi"})
	if f := readFrame(t, host); f.Type != proto.FrameAck {
		t.Fatalf("start got %q, want ack", f.Type)
	}
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "result", ID: 4, Exit: 0})
	f := readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("host got %q after a failed result write, want cmd-error", f.Type)
	}
}

// TestAuditResultRequiresStart pins the start→result ordering on the relay: a
// result whose id has no open start is refused (nothing persisted, no ack)
// whether it arrives alone or before its start. The start is still accepted
// afterwards and settles as unknown when the session ends.
func TestAuditResultRequiresStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind string
	}{
		{"command", auditKindCommand},
		{"file", auditKindFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newTestRig(t)
			host, reg := rig.registerHost(t, wsHostPubkey)
			defer host.close()
			token := rig.approve(t, reg)
			agent, _ := rig.connectAgent(t, token)
			defer agent.close()
			_ = readFrame(t, host)

			result := auditPayload{Kind: tc.kind, Phase: "result", ID: 9, Exit: 0}
			start := auditPayload{Kind: tc.kind, Phase: "start", ID: 9, Text: "echo hi"}
			if tc.kind == auditKindFile {
				result.Dir, result.Path, result.Status = "push", "/srv/x.bin", "completed"
				start.Text = ""
				start.Dir, start.Path = "push", "/srv/x.bin"
			}

			// Result before any start: refused and dropped.
			writeJSON(t, host.fc, proto.FrameCmd, result)
			f := readFrame(t, host)
			if f.Type != proto.FrameCmdError {
				t.Fatalf("result without start got %q, want cmd-error", f.Type)
			}
			var refused struct {
				Reason string `json:"reason"`
				Kind   string `json:"kind"`
				ID     uint64 `json:"id"`
			}
			if err := json.Unmarshal(f.JSON, &refused); err != nil || refused.Reason != "result-without-start" {
				t.Fatalf("refusal = %+v (err %v), want reason result-without-start", refused, err)
			}
			// The refusal names the record so the host settles this one wait
			// instead of treating the reply as an audit outage and hard-pausing
			// the session (during teardown the record is already closed out).
			if refused.Kind != tc.kind || refused.ID != 9 {
				t.Fatalf("refusal names (%q, %d), want (%q, 9)", refused.Kind, refused.ID, tc.kind)
			}
			if tc.kind == auditKindFile {
				if starts, results := rig.audit.fileCounts(); starts != 0 || results != 0 {
					t.Fatalf("file audit = %d starts / %d results, want 0/0", starts, results)
				}
			} else {
				if starts, results := rig.audit.counts(); starts != 0 || results != 0 {
					t.Fatalf("command audit = %d starts / %d results, want 0/0", starts, results)
				}
			}

			// The start itself is accepted; the refused result left no outcome
			// behind, so the open start settles as unknown on close.
			writeJSON(t, host.fc, proto.FrameCmd, start)
			if ack := readAck(t, host); ack.Kind != tc.kind || ack.ID != 9 || ack.Phase != "start" {
				t.Fatalf("start ack = %+v", ack)
			}
			host.close()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if tc.kind == auditKindFile {
					if ids := rig.audit.fileUnknownIDs(); len(ids) == 1 && ids[0] == 9 {
						return
					}
				} else if ids := rig.audit.unknownIDs(); len(ids) == 1 && ids[0] == 9 {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Fatal("open start after the refused result was not settled as unknown on close")
		})
	}
}

func TestAuditUnknownOnDisconnect(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 11, Text: "sleep 60"})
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
		t.Fatalf("over-cap registration frame type=%q frame_len=%d, want close/too-many-pending", f.Type, len(f.JSON))
	}
}

// dialWithHeader upgrades with an optional forwarded-IP header and returns
// the HTTP response on failure (nil on success).
func dialWithHeader(t *testing.T, srv *httptest.Server, path, header, ip string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	opts := &websocket.DialOptions{}
	if header != "" {
		opts.HTTPHeader = http.Header{header: []string{ip}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+path, opts)
}

// badAgentAuth sends an invalid token and reports whether the relay answered
// with a close frame. A close is the expected rejection; nil means the bad
// token was accepted.
func badAgentAuth(t *testing.T, srv *httptest.Server, header, ip string) error {
	t.Helper()
	ws, _, err := dialWithHeader(t, srv, "/ws/agent", header, ip)
	if err != nil {
		return err
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, _ := json.Marshal(map[string]string{"token": "not-a-token", "pubkey": wsAgentPubkey})
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"type":"agent-hello","data":`+string(raw)+`}`)); err != nil {
		return err
	}
	_, msg, err := ws.Read(ctx)
	if err != nil {
		return nil // transport close also means rejected
	}
	if !strings.Contains(string(msg), `"close"`) {
		return fmt.Errorf("bad token was accepted: %s", msg)
	}
	return nil
}

// dialPairWithHeader upgrades with an optional forwarded-IP header and wraps
// the connection in the pair helpers used by the relay tests.
func dialPairWithHeader(t *testing.T, srv *httptest.Server, path, header, ip string) wsPair {
	t.Helper()
	ws, _, err := dialWithHeader(t, srv, path, header, ip)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	fc := proto.NewFrameConn(ws)
	return wsPair{ws: ws, fc: fc, dispatch: proto.NewDispatch(fc)}
}

// openHalfHandshake completes the upgrade and leaves the first frame unsent,
// so the connection keeps one in-flight handshake slot until it is closed.
func openHalfHandshake(t *testing.T, srv *httptest.Server, path, header, ip string) *websocket.Conn {
	t.Helper()
	ws, _, err := dialWithHeader(t, srv, path, header, ip)
	if err != nil {
		t.Fatalf("half-open upgrade %s: %v", path, err)
	}
	return ws
}

// upgradeStatus attempts an upgrade and reports the HTTP status of a refusal,
// or 0 when the upgrade was admitted (an admitted connection is closed again).
func upgradeStatus(t *testing.T, srv *httptest.Server, path, header, ip string) int {
	t.Helper()
	ws, resp, err := dialWithHeader(t, srv, path, header, ip)
	if err == nil {
		_ = ws.Close(websocket.StatusNormalClosure, "")
		return 0
	}
	if resp == nil {
		t.Fatalf("upgrade %s failed without a response: %v", path, err)
	}
	return resp.StatusCode
}

// newLimitRig builds a relay with explicit handler limits. The store keeps a
// wide registration bucket so handshake assertions are not shadowed by
// registration rate limiting.
func newLimitRig(t *testing.T, cfg HandlerConfig) *testRig {
	t.Helper()
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	audit := &fakeAudit{}
	cfg.Audit = audit
	handler, mux := newHandler(st, cfg)
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { srv.Close(); st.Stop() })
	return &testRig{store: st, srv: srv, audit: audit, handler: handler, maxAuth: DefaultAuthBurst}
}

// TestHandshakeBudgetsAreIndependentPerEndpoint pins that the two entry points
// keep separate in-flight budgets. The probe behind the fix opened half-open
// /ws/host upgrades and then got 429 on /ws/agent as well, because both
// endpoints shared one counter.
func TestHandshakeBudgetsAreIndependentPerEndpoint(t *testing.T) {
	for _, tc := range []struct{ name, saturated, other string }{
		{"host saturated keeps agent open", "/ws/host", "/ws/agent"},
		{"agent saturated keeps host open", "/ws/agent", "/ws/host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newLimitRig(t, HandlerConfig{
				HandshakeTimeout:       30 * time.Second,
				MaxInflightHandshakes:  2,
				MaxHandshakesPerSource: 2,
			})
			var held []*websocket.Conn
			for i := 0; i < 2; i++ {
				held = append(held, openHalfHandshake(t, rig.srv, tc.saturated, "", ""))
			}
			t.Cleanup(func() {
				for _, ws := range held {
					_ = ws.Close(websocket.StatusNormalClosure, "")
				}
			})
			if code := upgradeStatus(t, rig.srv, tc.saturated, "", ""); code != http.StatusTooManyRequests {
				t.Fatalf("saturated endpoint admitted another upgrade (status %d), want 429", code)
			}
			if code := upgradeStatus(t, rig.srv, tc.other, "", ""); code != 0 {
				t.Fatalf("other endpoint refused the upgrade (status %d) while the first endpoint was saturated", code)
			}
		})
	}
}

// TestGlobalInflightHandshakeCapIsPerEndpoint proves the global cap is
// enforced at the upgrade boundary, not merely tracked: two half-open
// upgrades fill it while the per-source budget is far from exhausted, a third
// is refused, and the other endpoint keeps its own global allowance.
func TestGlobalInflightHandshakeCapIsPerEndpoint(t *testing.T) {
	rig := newLimitRig(t, HandlerConfig{
		HandshakeTimeout:       30 * time.Second,
		MaxInflightHandshakes:  2,
		MaxHandshakesPerSource: 10,
	})
	var held []*websocket.Conn
	for i := 0; i < 2; i++ {
		held = append(held, openHalfHandshake(t, rig.srv, "/ws/host", "", ""))
	}
	t.Cleanup(func() {
		for _, ws := range held {
			_ = ws.Close(websocket.StatusNormalClosure, "")
		}
	})
	if code := upgradeStatus(t, rig.srv, "/ws/host", "", ""); code != http.StatusTooManyRequests {
		t.Fatalf("third host upgrade returned %d, want 429 from the global cap", code)
	}
	if code := upgradeStatus(t, rig.srv, "/ws/agent", "", ""); code != 0 {
		t.Fatalf("agent endpoint hit the host endpoint's global cap (status %d)", code)
	}
}

// TestAgentAuthFailureBudgetDoesNotBlockHost exercises the two budget maps
// with real upgrades: exhausting the agent auth-failure budget returns 429 on
// agent upgrades while host upgrades and registration still work.
func TestAgentAuthFailureBudgetDoesNotBlockHost(t *testing.T) {
	rig := newLimitRig(t, HandlerConfig{
		HandshakeTimeout:       5 * time.Second,
		MaxAuthFailures:        2,
		MaxInflightHandshakes:  16,
		MaxHandshakesPerSource: 8,
	})
	for i := 0; i < 2; i++ {
		if err := badAgentAuth(t, rig.srv, "", ""); err != nil {
			t.Fatalf("bad agent auth %d: %v", i, err)
		}
	}
	if code := upgradeStatus(t, rig.srv, "/ws/agent", "", ""); code != http.StatusTooManyRequests {
		t.Fatalf("agent upgrade after the failure budget returned %d, want 429", code)
	}
	host := dialPairWithHeader(t, rig.srv, "/ws/host", "", "")
	defer host.close()
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{Hostname: "PC", HostPubkey: wsHostPubkey})
	if f := readFrame(t, host); f.Type != proto.FrameRegistered {
		t.Fatalf("host registration got %q while the agent failure budget was exhausted, want registered", f.Type)
	}
}

// TestForwardedAddressesStayCollapsedWithoutTrustedHeader keeps the intended
// default: without a trusted proxy header the rate-limit key is RemoteAddr, so
// spoofed X-Forwarded-For values cannot buy extra handshake slots.
func TestForwardedAddressesStayCollapsedWithoutTrustedHeader(t *testing.T) {
	rig := newLimitRig(t, HandlerConfig{
		HandshakeTimeout:       30 * time.Second,
		MaxInflightHandshakes:  8,
		MaxHandshakesPerSource: 2,
	})
	var held []*websocket.Conn
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		held = append(held, openHalfHandshake(t, rig.srv, "/ws/host", "X-Forwarded-For", ip))
	}
	t.Cleanup(func() {
		for _, ws := range held {
			_ = ws.Close(websocket.StatusNormalClosure, "")
		}
	})
	if code := upgradeStatus(t, rig.srv, "/ws/host", "X-Forwarded-For", "203.0.113.3"); code != http.StatusTooManyRequests {
		t.Fatalf("a third forwarded address bypassed the default single-key budget (status %d, want 429)", code)
	}
}

// TestRegistrationBucketCollapsesForwardedAddressesByDefault pins the default
// registration budget end to end: five registrations from one relay-visible
// source exhaust it, and a fresh X-Forwarded-For does not reset it.
func TestRegistrationBucketCollapsesForwardedAddressesByDefault(t *testing.T) {
	st := NewStore(Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test"})
	defer st.Stop()
	srv := httptest.NewServer(NewHandlerConfig(st, HandlerConfig{
		HandshakeTimeout:       5 * time.Second,
		MaxInflightHandshakes:  64,
		MaxHandshakesPerSource: 16,
	}))
	defer srv.Close()

	var hosts []wsPair
	defer func() {
		for _, p := range hosts {
			p.close()
		}
	}()
	for i := 0; i < DefaultRegisterBurst; i++ {
		pair := dialPairWithHeader(t, srv, "/ws/host", "X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		hosts = append(hosts, pair)
		writeJSON(t, pair.fc, proto.FrameHello, helloPayload{Hostname: "PC", HostPubkey: wsHostPubkey})
		if f := readFrame(t, pair); f.Type != proto.FrameRegistered {
			t.Fatalf("registration %d got %q, want registered", i, f.Type)
		}
	}
	last := dialPairWithHeader(t, srv, "/ws/host", "X-Forwarded-For", "198.51.100.200")
	hosts = append(hosts, last)
	writeJSON(t, last.fc, proto.FrameHello, helloPayload{Hostname: "PC", HostPubkey: wsHostPubkey})
	f := readFrame(t, last)
	var cp closePayload
	if f.Type != proto.FrameClose || json.Unmarshal(f.JSON, &cp) != nil || cp.Reason != "rate-limited" {
		// Print the decoded reason, never the raw frame: when the bucket lets a
		// registration through, the frame here is the registered reply, whose
		// body carries the pairing code.
		t.Fatalf("fresh forwarded address got type=%q reason=%q after the shared bucket drained, want close/rate-limited",
			f.Type, cp.Reason)
	}
}

// TestAbuseLimitsAreConfigurable proves the budgets are operators' to widen:
// the same shape of traffic passes once a larger budget is configured.
func TestAbuseLimitsAreConfigurable(t *testing.T) {
	t.Run("register bucket", func(t *testing.T) {
		st := NewStore(Config{
			SessionTTL:     time.Minute,
			TokenTTL:       time.Minute,
			ExternalURL:    "https://relay.example.test",
			RegisterBurst:  20,
			RegisterRefill: time.Minute,
			MaxPending:     100,
		})
		defer st.Stop()
		info := HostInfo{Hostname: "PC", HostPubkey: wsHostPubkey, RemoteIP: "203.0.113.9"}
		for i := 0; i < 20; i++ {
			if _, err := st.Register(info); err != nil {
				t.Fatalf("registration %d under a configured burst of 20: %v", i, err)
			}
		}
		if _, err := st.Register(info); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("registration 21 = %v, want ErrRateLimited", err)
		}
	})
	t.Run("handshake budget", func(t *testing.T) {
		rig := newLimitRig(t, HandlerConfig{
			HandshakeTimeout:       30 * time.Second,
			MaxInflightHandshakes:  8,
			MaxHandshakesPerSource: 4,
		})
		var held []*websocket.Conn
		for i := 0; i < 4; i++ {
			held = append(held, openHalfHandshake(t, rig.srv, "/ws/host", "", ""))
		}
		t.Cleanup(func() {
			for _, ws := range held {
				_ = ws.Close(websocket.StatusNormalClosure, "")
			}
		})
		if code := upgradeStatus(t, rig.srv, "/ws/host", "", ""); code != http.StatusTooManyRequests {
			t.Fatalf("upgrade past a configured per-source budget of 4 returned %d, want 429", code)
		}
	})
}

func TestTrustedProxyHeaderKeysAuthLimits(t *testing.T) {
	st := NewStore(Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test", RegisterBurst: 100})
	defer st.Stop()
	mux := NewHandlerConfig(st, HandlerConfig{
		Audit:              &fakeAudit{},
		MaxAuthFailures:    2,
		AuthFailureWindow:  time.Minute,
		TrustedProxyHeader: "X-Forwarded-For",
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for i := 0; i < 2; i++ {
		if err := badAgentAuth(t, srv, "X-Forwarded-For", "203.0.113.7"); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, resp, err := dialWithHeader(t, srv, "/ws/agent", "X-Forwarded-For", "203.0.113.7"); err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("same forwarded IP after two failures = %v, want 429", err)
	}
	// A different real client must keep its own budget.
	ws, _, err := dialWithHeader(t, srv, "/ws/agent", "X-Forwarded-For", "203.0.113.8")
	if err != nil {
		t.Fatalf("different forwarded IP was refused: %v", err)
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

func TestForgedForwardedHeaderIgnoredByDefault(t *testing.T) {
	st := NewStore(Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test", RegisterBurst: 100})
	defer st.Stop()
	mux := NewHandlerConfig(st, HandlerConfig{
		Audit:             &fakeAudit{},
		MaxAuthFailures:   2,
		AuthFailureWindow: time.Minute,
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for i, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if err := badAgentAuth(t, srv, "X-Forwarded-For", ip); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, resp, err := dialWithHeader(t, srv, "/ws/agent", "X-Forwarded-For", "198.51.100.3"); err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("forged header bypassed the failure budget: err=%v resp=%v", err, resp)
	}
}

func TestUpgradeReservesHandshakeBudget(t *testing.T) {
	st := NewStore(Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test", RegisterBurst: 100})
	defer st.Stop()
	mux := NewHandlerConfig(st, HandlerConfig{
		Audit:                  &fakeAudit{},
		HandshakeTimeout:       5 * time.Second,
		MaxInflightHandshakes:  1,
		MaxHandshakesPerSource: 1,
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	first, _, err := dialWithHeader(t, srv, "/ws/host", "", "")
	if err != nil {
		t.Fatalf("first upgrade: %v", err)
	}
	defer first.Close(websocket.StatusNormalClosure, "")

	rejected := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !rejected {
		second, resp, err := dialWithHeader(t, srv, "/ws/host", "", "")
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
				rejected = true
				break
			}
			t.Fatalf("second upgrade error = %v", err)
		}
		_ = second.Close(websocket.StatusNormalClosure, "")
		time.Sleep(10 * time.Millisecond)
	}
	if !rejected {
		t.Fatal("a second anonymous handshake was admitted past the budget")
	}

	// The admitted connection keeps working while the budget is saturated.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hello, _ := json.Marshal(helloPayload{HostPubkey: wsHostPubkey})
	_ = first.Write(ctx, websocket.MessageText, []byte(`{"type":"hello","data":`+string(hello)+`}`))
	_, raw, err := first.Read(ctx)
	if err != nil {
		t.Fatalf("admitted connection stopped working: %v", err)
	}
	if !strings.Contains(string(raw), "registered") {
		t.Fatal("admitted connection did not receive a registered frame")
	}

	// Closing the handshake releases the slot.
	_ = first.Close(websocket.StatusNormalClosure, "")
	recovered := false
	for time.Now().Before(deadline.Add(2*time.Second)) && !recovered {
		ws, _, err := dialWithHeader(t, srv, "/ws/host", "", "")
		if err == nil {
			recovered = true
			_ = ws.Close(websocket.StatusNormalClosure, "")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("handshake slot was not released after the connection closed")
	}
}

func TestForgedLeadingForwardedValueIsIgnored(t *testing.T) {
	st := NewStore(Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test", RegisterBurst: 100})
	defer st.Stop()
	mux := NewHandlerConfig(st, HandlerConfig{
		Audit:              &fakeAudit{},
		MaxAuthFailures:    2,
		AuthFailureWindow:  time.Minute,
		TrustedProxyHeader: "X-Forwarded-For",
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// An append-style proxy leaves client input first and appends the real
	// source last; the forged prefix must not become a separate budget key.
	for i := 0; i < 2; i++ {
		header := fmt.Sprintf("203.0.113.%d, 198.51.100.77", 50+i)
		if err := badAgentAuth(t, srv, "X-Forwarded-For", header); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, resp, err := dialWithHeader(t, srv, "/ws/agent", "X-Forwarded-For", "203.0.113.99, 198.51.100.77"); err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("forged leading value bypassed the real-source budget: err=%v resp=%v", err, resp)
	}
	ws, _, err := dialWithHeader(t, srv, "/ws/agent", "X-Forwarded-For", "203.0.113.1, 198.51.100.78")
	if err != nil {
		t.Fatalf("different real source was refused: %v", err)
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

func TestDeployProxyTemplatesOverwriteForwardedFor(t *testing.T) {
	nginx, err := os.ReadFile("../../deploy/nginx.conf.tmpl")
	if err != nil {
		t.Fatalf("read nginx template: %v", err)
	}
	if strings.Contains(string(nginx), "$proxy_add_x_forwarded_for") {
		t.Fatal("nginx template still appends client-supplied X-Forwarded-For")
	}
	if got := strings.Count(string(nginx), "proxy_set_header X-Forwarded-For $remote_addr;"); got != 2 {
		t.Fatalf("nginx template overrides X-Forwarded-For %d times, want 2", got)
	}
	caddy, err := os.ReadFile("../../deploy/Caddyfile.tmpl")
	if err != nil {
		t.Fatalf("read Caddy template: %v", err)
	}
	if !strings.Contains(string(caddy), "header_up X-Forwarded-For {remote_host}") {
		t.Fatal("Caddy template does not overwrite X-Forwarded-For")
	}
	// The edge templates only help when the relay itself trusts the header.
	// Both must say so, and the compose example must enable it by default:
	// otherwise every client behind the proxy collapses into one key and a
	// single anonymous client can exhaust the budgets for everyone.
	for name, body := range map[string]string{"nginx": string(nginx), "caddy": string(caddy)} {
		if !strings.Contains(body, "trusted-proxy-header") {
			t.Fatalf("%s template does not tell the operator to enable the trusted proxy header", name)
		}
	}
	compose, err := os.ReadFile("../../deploy/docker-compose.yml")
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	// Single-dash interpolation only defaults when the variable is unset. The
	// ":-" form would replace an explicit empty value with the default again,
	// making "disable trust" impossible for direct or XFF-rewriting setups.
	if !strings.Contains(string(compose), "QUICKRELAY_TRUSTED_PROXY_HEADER: ${QUICKRELAY_TRUSTED_PROXY_HEADER-X-Forwarded-For}") {
		t.Fatal("compose example does not default QUICKRELAY_TRUSTED_PROXY_HEADER with single-dash interpolation")
	}
	if strings.Contains(string(compose), "${QUICKRELAY_TRUSTED_PROXY_HEADER:-") {
		t.Fatal("compose example uses ':-', which makes an explicit empty trusted header impossible")
	}
}

// composeProbeBudget bounds the "docker compose version" availability probe
// and composeRenderBudget the full "docker compose config" render. Measured on
// the development machine under extreme ambient load (load average 300-800,
// 16-core host): the probe ran 0.24-1.07s per call and the render 0.23-0.42s;
// the relay package's whole three-render test took 1.23s in that state.
// Windows CI is much slower on a cold docker start: push run 51310200709
// (head 18cc0cf, 2026-12-23, windows job) measured
// TestComposeDownloadMountUsesHostVariable at 17.52s end to end (probe +
// render, split not visible in the log) while the Linux check job on the same
// commit took 1.18s; pull_request run 51310211798 measured 10.58s on Windows
// and 0.31s on the check job. The budgets are sized against that worst
// observation (17.52s): probe 45s and render 60s each exceed it by ~2.5x and
// ~3.4x even if the whole 17.52s sat in one call, so a slow-but-working docker
// on a cold runner stays green while a wedged daemon (a credential helper or
// context resolution can stall the CLI for much longer than the interpolation
// itself) still trips the bound inside one case.
const (
	composeProbeBudget  = 45 * time.Second
	composeRenderBudget = 60 * time.Second
)

// composeProbeOnce caches the "docker compose version" availability probe
// across the package's render calls: a wedged docker costs one bounded timeout
// skip, not one per caller.
var composeProbeOnce sync.Once
var composeProbeErr error

// runComposeConfig renders the bundled compose file with the given extra
// environment and returns the relay service's environment map. It passes an
// empty --env-file so a developer's deploy/.env (which the compose file's own
// instructions tell them to create) cannot leak into the probe. It skips when
// docker compose is unavailable, so the suite stays runnable without it.
//
// Both docker calls are bounded through testproc (item 202): a docker CLI
// whose daemon is wedged used to block here with no deadline at all, which
// dragged the whole relay package into the go-test global timeout and lost
// every other case's result. A stuck probe now skips this case with the
// timeout visible, and a stuck render fails this case with stream tails.
func runComposeConfig(t *testing.T, extraEnv []string) map[string]string {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed; the compose interpolation probe needs it")
	}
	composeProbeOnce.Do(func() {
		probe := testproc.RunQuiet(testproc.Options{Budget: composeProbeBudget}, "docker", "compose", "version")
		composeProbeErr = probe.Err
	})
	if composeProbeErr != nil {
		t.Skipf("docker compose plugin unavailable (probe error: %v)", composeProbeErr)
	}
	emptyEnv := filepath.Join(t.TempDir(), "empty.env")
	if err := os.WriteFile(emptyEnv, nil, 0o600); err != nil {
		t.Fatalf("write empty env file: %v", err)
	}
	env := []string{}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "QUICKRELAY_EXTERNAL_URL=") || strings.HasPrefix(kv, "ADMIN_PASSWORD=") ||
			strings.HasPrefix(kv, "QUICKRELAY_TRUSTED_PROXY_HEADER=") || strings.HasPrefix(kv, "QUICKRELAY_DOWNLOADS_DIR=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "QUICKRELAY_EXTERNAL_URL=https://relay.example.com", "ADMIN_PASSWORD=test-password")
	env = append(env, extraEnv...)
	render := testproc.Run(t, testproc.Options{Budget: composeRenderBudget, Env: env}, "docker", "compose", "--env-file", emptyEnv,
		"-f", "../../deploy/docker-compose.yml", "config", "--format", "json")
	if render.Err != nil {
		t.Fatalf("docker compose config: %v: %s", render.Err, render.Stderr)
	}
	out := render.Stdout
	var doc struct {
		Services map[string]struct {
			Environment map[string]string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("decode compose config: %v", err)
	}
	svc, ok := doc.Services["quickrelay"]
	if !ok {
		t.Fatalf("compose config has no quickrelay service: %s", out)
	}
	return svc.Environment
}

// TestComposeTrustedHeaderEmptyStringDisablesTrust pins the full interpolation
// contract of the bundled compose file: unset gets the edge default, an
// explicit empty value reaches the relay as an empty trusted header (which
// disables trust), and a custom value passes through.
func TestComposeTrustedHeaderEmptyStringDisablesTrust(t *testing.T) {
	env := runComposeConfig(t, []string{"QUICKRELAY_TRUSTED_PROXY_HEADER="})
	if got, ok := env["QUICKRELAY_TRUSTED_PROXY_HEADER"]; !ok || got != "" {
		t.Fatalf("empty trusted header rendered as %q (present=%v), want an empty value", got, ok)
	}
	env = runComposeConfig(t, nil)
	if got := env["QUICKRELAY_TRUSTED_PROXY_HEADER"]; got != "X-Forwarded-For" {
		t.Fatalf("unset trusted header rendered as %q, want the X-Forwarded-For default", got)
	}
	env = runComposeConfig(t, []string{"QUICKRELAY_TRUSTED_PROXY_HEADER=X-Real-IP"})
	if got := env["QUICKRELAY_TRUSTED_PROXY_HEADER"]; got != "X-Real-IP" {
		t.Fatalf("custom trusted header rendered as %q, want X-Real-IP", got)
	}
}

func TestAuthFailureSourcesAreReclaimedAndBounded(t *testing.T) {
	clock := newFakeClock()
	h := &Handler{
		cfg:      HandlerConfig{Now: clock.Now, AuthFailureWindow: time.Minute, MaxAuthFailures: 1},
		failures: make(map[string][]time.Time),
	}
	h.lastFailurePrune = clock.Now()

	// Merely checking a source must not create an entry.
	for i := 0; i < 500; i++ {
		if h.authFailureExceeded(fmt.Sprintf("source-%d", i)) {
			t.Fatalf("fresh source %d was already limited", i)
		}
	}
	if got := h.failureSources(); got != 0 {
		t.Fatalf("read-only checks created %d failure entries", got)
	}

	for i := 0; i < 500; i++ {
		h.recordAuthFailure(fmt.Sprintf("source-%d", i))
	}
	if got := h.failureSources(); got != 500 {
		t.Fatalf("failure sources = %d, want 500", got)
	}
	clock.Advance(2 * time.Minute)
	_ = h.authFailureExceeded("another-source")
	if got := h.failureSources(); got != 0 {
		t.Fatalf("expired failure sources kept: %d", got)
	}

	// A successful login clears its source.
	h.recordAuthFailure("successful-source")
	h.clearAuthFailures("successful-source")
	if got := h.failureSources(); got != 0 {
		t.Fatalf("successful login left %d sources", got)
	}

	// The table stays bounded under a source flood.
	for i := 0; i < maxAuthSources+200; i++ {
		h.recordAuthFailure(fmt.Sprintf("flood-%d", i))
	}
	if got := h.failureSources(); got > maxAuthSources {
		t.Fatalf("failure sources = %d, want <= %d", got, maxAuthSources)
	}
}

func TestJanitorReclaimsAuthSourcesWithoutRequests(t *testing.T) {
	clock := newFakeClock()
	st := NewStore(Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		Now:             clock.Now,
		JanitorInterval: 10 * time.Millisecond,
	})
	defer st.Stop()
	h, _ := newHandler(st, HandlerConfig{Now: clock.Now, AuthFailureWindow: time.Minute, MaxAuthFailures: 3})
	for i := 0; i < 100; i++ {
		h.recordAuthFailure(fmt.Sprintf("idle-src-%d", i))
	}
	if got := h.failureSources(); got != 100 {
		t.Fatalf("failure sources = %d, want 100", got)
	}
	clock.Advance(2 * time.Minute)
	// No authentication request is made: only the background janitor runs.
	deadline := time.Now().Add(2 * time.Second)
	for h.failureSources() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("janitor left %d expired sources without requests", h.failureSources())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestJanitorUsesAuthClockForFailureExpiry(t *testing.T) {
	authClock := newFakeClock()
	storeClock := newFakeClock()
	storeClock.Advance(24 * time.Hour)

	st := NewStore(Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		Now:             storeClock.Now,
		JanitorInterval: time.Hour,
	})
	defer st.Stop()
	h, _ := newHandler(st, HandlerConfig{Now: authClock.Now, AuthFailureWindow: time.Minute, MaxAuthFailures: 3})
	for i := 0; i < 3; i++ {
		h.recordAuthFailure("shared-src")
	}
	// The store clock is 24h ahead; a janitor sweep must not expire failures
	// stamped by the handler's own clock.
	st.reapNow()
	if got := h.failureSources(); got != 1 {
		t.Fatalf("reapNow with a skewed store clock dropped unexpired failures: sources=%d", got)
	}
	if !h.authFailureExceeded("shared-src") {
		t.Fatal("unexpired failure budget was cleared by the store clock")
	}
	// Once the handler clock passes the window, the same sweep reclaims it.
	authClock.Advance(2 * time.Minute)
	st.reapNow()
	if got := h.failureSources(); got != 0 {
		t.Fatalf("reapNow left %d expired auth sources after the auth window", got)
	}
}

func TestJanitorSweepReclaimsAuthSourcesImmediately(t *testing.T) {
	clock := newFakeClock()
	st := NewStore(Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		Now:             clock.Now,
		JanitorInterval: time.Hour,
	})
	defer st.Stop()
	h, _ := newHandler(st, HandlerConfig{Now: clock.Now, AuthFailureWindow: time.Minute, MaxAuthFailures: 3})
	h.recordAuthFailure("idle-a")
	h.recordAuthFailure("idle-b")
	clock.Advance(2 * time.Minute)
	st.reapNow()
	if got := h.failureSources(); got != 0 {
		t.Fatalf("reapNow left %d expired auth sources", got)
	}
}

func readAck(t *testing.T, p wsPair) ackPayload {
	t.Helper()
	f := readFrame(t, p)
	if f.Type != proto.FrameAck {
		t.Fatalf("got %q, want ack (frame=%s)", f.Type, f.JSON)
	}
	var ack ackPayload
	if err := json.Unmarshal(f.JSON, &ack); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	return ack
}

// TestSanitizeAuditReason pins the shared bound for host-reported failure
// reasons: format characters such as a bidi override are dropped, whitespace
// collapses to single spaces, and an over-long reason is cut on a rune
// boundary inside maxAuditReasonBytes with the truncation marker. The result
// is idempotent, so the console applying the same rule again cannot change a
// reason the relay already cleaned.
func TestSanitizeAuditReason(t *testing.T) {
	if got := SanitizeAuditReason("传输‮失败"); got != "传输 失败" {
		t.Fatalf("bidi override reason = %q, want it folded to a space (host basis)", got)
	}
	if got := SanitizeAuditReason("disk\n\tfull\x01 now "); got != "disk full now" {
		t.Fatalf("folded reason = %q, want %q", got, "disk full now")
	}
	long := strings.Repeat("文件不存在", 200)
	got := SanitizeAuditReason(long)
	if len(got) > maxAuditReasonBytes {
		t.Fatalf("truncated reason = %d bytes, want <= %d", len(got), maxAuditReasonBytes)
	}
	if !strings.HasSuffix(got, auditReasonTruncatedMark) {
		t.Fatalf("truncated reason = %q, want the marker %q", got, auditReasonTruncatedMark)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("truncated reason = %q, want valid UTF-8 without a half rune", got)
	}
	if again := SanitizeAuditReason(got); again != got {
		t.Fatalf("sanitize is not idempotent: %q -> %q", got, again)
	}
}

// TestSanitizeAuditFrameReasonKeepsOtherFields pins that the entry rewrite
// only replaces the reason value: fields the relay does not model (target)
// must still reach the audit sink, because the sink parses the raw frame.
func TestSanitizeAuditFrameReasonKeepsOtherFields(t *testing.T) {
	reason := "改名‮失败"
	raw := json.RawMessage(`{"kind":"file","phase":"result","id":4,"dir":"rename","path":"/a","target":"/b","status":"failed","reason":"` + reason + `"}`)
	out := sanitizeAuditFrameReason(raw, reason)
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("decode rewritten frame: %v", err)
	}
	if decoded["target"] != "/b" || decoded["dir"] != "rename" || decoded["path"] != "/a" {
		t.Fatalf("rewritten frame lost fields: %v", decoded)
	}
	if decoded["reason"] != "改名 失败" {
		t.Fatalf("rewritten reason = %v, want cleaned text", decoded["reason"])
	}
	// A clean reason leaves the frame untouched.
	clean := json.RawMessage(`{"reason":"传输未完成"}`)
	if got := sanitizeAuditFrameReason(clean, "传输未完成"); !bytes.Equal(got, clean) {
		t.Fatalf("clean frame rewritten: %s", got)
	}
}

// TestAuditReasonSanitizedAtRelayEntry pins the wire path: a (potentially
// modified) host that reports an oversized reason carrying a bidi override
// must not get it into the audit sink. The console renders the same value it
// stores, so the sink boundary is the page boundary.
func TestAuditReasonSanitizedAtRelayEntry(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	dirty := strings.Repeat("长", 300) + "‮"
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 21, Text: "echo hi"})
	if ack := readAck(t, host); ack.Phase != "start" {
		t.Fatalf("start ack = %+v", ack)
	}
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "result", ID: 21, Status: "unknown", Reason: dirty})
	if ack := readAck(t, host); ack.Phase != "result" {
		t.Fatalf("result ack = %+v", ack)
	}

	rig.audit.mu.Lock()
	defer rig.audit.mu.Unlock()
	if len(rig.audit.results) != 1 {
		t.Fatalf("sink results = %d, want 1", len(rig.audit.results))
	}
	got := rig.audit.results[0].Reason
	if strings.Contains(got, "‮") {
		t.Fatalf("sink reason carries the bidi override: %q", got)
	}
	if len(got) > maxAuditReasonBytes {
		t.Fatalf("sink reason = %d bytes, want <= %d", len(got), maxAuditReasonBytes)
	}
	if !strings.HasSuffix(got, auditReasonTruncatedMark) {
		t.Fatalf("sink reason = %q, want the truncation marker", got)
	}
}

func TestFileAuditKeepsSeparateIDSpace(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	// A command and a file transfer share numeric id 3; each keeps its own
	// record and acknowledgement kind.
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 3, Text: "echo hi"})
	if ack := readAck(t, host); ack.Kind != auditKindCommand || ack.ID != 3 || ack.Phase != "start" {
		t.Fatalf("command start ack = %+v", ack)
	}
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "start", ID: 3, Dir: "push", Path: "/srv/data.bin"})
	if ack := readAck(t, host); ack.Kind != auditKindFile || ack.ID != 3 || ack.Phase != "start" {
		t.Fatalf("file start ack = %+v", ack)
	}
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "result", ID: 3, Exit: 0})
	if ack := readAck(t, host); ack.Kind != auditKindCommand || ack.ID != 3 || ack.Phase != "result" {
		t.Fatalf("command result ack = %+v", ack)
	}
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{
		Kind: auditKindFile, Phase: "result", ID: 3, Dir: "push", Path: "/srv/data.bin",
		Bytes: 9, SHA256: "deadbeef", Status: "completed",
	})
	if ack := readAck(t, host); ack.Kind != auditKindFile || ack.ID != 3 || ack.Phase != "result" {
		t.Fatalf("file result ack = %+v", ack)
	}

	if starts, results := rig.audit.counts(); starts != 1 || results != 1 {
		t.Fatalf("command audit counts = %d/%d, want 1/1", starts, results)
	}
	if starts, results := rig.audit.fileCounts(); starts != 1 || results != 1 {
		t.Fatalf("file audit counts = %d/%d, want 1/1", starts, results)
	}
	rig.audit.mu.Lock()
	fileResult := rig.audit.fileResults[0]
	rig.audit.mu.Unlock()
	if fileResult.Dir != "push" || fileResult.Path != "/srv/data.bin" || fileResult.Bytes != 9 || fileResult.Status != "completed" {
		t.Fatalf("file result payload = %+v", fileResult)
	}
}

// TestFileAuditReasonReachesSinkUntouched pins that the relay forwards a
// failed file result's reason without rewriting its bytes: the fake sink
// here decodes the raw frame it receives, so a reason that survives this
// path arrived intact from the host. It does not cover the real console
// sink's own parsing struct; that side is pinned by TestAuditLogFileResultRecordsReason
// in internal/console.
func TestFileAuditReasonReachesSinkUntouched(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	want := "open /C:/srv/missing.bin: no such file or directory"
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "start", ID: 8, Dir: "pull", Path: "/srv/missing.bin"})
	_ = readAck(t, host)
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{
		Kind: auditKindFile, Phase: "result", ID: 8, Dir: "pull", Path: "/srv/missing.bin",
		Status: "failed", Reason: want,
	})
	_ = readAck(t, host)

	if _, results := rig.audit.fileCounts(); results != 1 {
		t.Fatalf("file audit results = %d, want 1", results)
	}
	rig.audit.mu.Lock()
	fileResult := rig.audit.fileResults[0]
	rig.audit.mu.Unlock()
	if fileResult.Status != "failed" || fileResult.Reason != want {
		t.Fatalf("file result payload = %+v, want failed with reason %q", fileResult, want)
	}
}

func TestFileAuditUnknownOnDisconnectKeepsKind(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 5, Text: "sleep 60"})
	_ = readAck(t, host)
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "start", ID: 5, Dir: "pull", Path: "/srv/secret.bin"})
	_ = readAck(t, host)
	// A destructive FileCmd left between start and result must also become
	// unknown; it shares the file id space.
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "start", ID: 6, Dir: "remove", Path: "/srv/secret.bin"})
	_ = readAck(t, host)
	host.close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cmdIDs := rig.audit.unknownIDs()
		fileIDs := rig.audit.fileUnknownIDs()
		slices.Sort(cmdIDs)
		slices.Sort(fileIDs)
		if slices.Equal(cmdIDs, []uint64{5}) && slices.Equal(fileIDs, []uint64{5, 6}) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	cmdIDs := rig.audit.unknownIDs()
	fileIDs := rig.audit.fileUnknownIDs()
	slices.Sort(cmdIDs)
	slices.Sort(fileIDs)
	t.Fatalf("unknown command ids = %v, unknown file ids = %v (order-independent), want [5] and [5 6]", cmdIDs, fileIDs)
}

func TestFileAuditWriteFailureWithholdsAck(t *testing.T) {
	rig := newTestRig(t)
	rig.audit.setFailFile(true)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "start", ID: 4, Dir: "push", Path: "/srv/x"})
	f := readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("host got %q after a failed file start, want cmd-error", f.Type)
	}

	// A failed file result also withholds its ack.
	rig.audit.setFailFile(false)
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "start", ID: 6, Dir: "push", Path: "/srv/y"})
	_ = readAck(t, host)
	rig.audit.setFailFile(true)
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Kind: auditKindFile, Phase: "result", ID: 6, Dir: "push", Path: "/srv/y", Status: "completed"})
	f = readFrame(t, host)
	if f.Type != proto.FrameCmdError {
		t.Fatalf("host got %q after a failed file result, want cmd-error", f.Type)
	}
}

func TestAgentByeClosesWithAgentQuit(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	_ = readFrame(t, host)

	writeFrame(t, agent.fc, proto.Frame{Type: proto.FrameBye})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := rig.store.Get(reg.SessionID)
		if ok && got.State == StateClosed {
			if got.CloseReason != "agent-quit" {
				t.Fatalf("close reason = %q, want agent-quit", got.CloseReason)
			}
			f := readFrame(t, host)
			if f.Type != proto.FrameClose {
				t.Fatalf("host got %q after agent bye, want close", f.Type)
			}
			var cp closePayload
			if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "agent-quit" {
				t.Fatalf("host close = %+v, err %v", cp, err)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("session was not closed after the agent bye frame")
}

// TestAuditStartPersistedDuringCloseIsMarkedUnknown covers the race where a
// start record is still being persisted when the session closes: the close
// sweep must still leave a result line for it.
func TestAuditStartPersistedDuringCloseIsMarkedUnknown(t *testing.T) {
	for _, kind := range []string{auditKindCommand, auditKindFile} {
		t.Run(kind, func(t *testing.T) {
			rig := newTestRig(t)
			host, reg := rig.registerHost(t, wsHostPubkey)
			defer host.close()
			token := rig.approve(t, reg)
			agent, _ := rig.connectAgent(t, token)
			_ = readFrame(t, host)

			entered, release := rig.audit.blockStart()
			payload := auditPayload{Kind: kind, Phase: "start", ID: 9}
			if kind == auditKindFile {
				payload.Dir, payload.Path = "push", "/srv/race.bin"
			} else {
				payload.Text = "echo race"
			}
			writeJSON(t, host.fc, proto.FrameCmd, payload)
			// Bounded wait (item 202): the entered signal comes from the
			// handler goroutine reaching the audit sink. An unbounded receive
			// here turned a pipeline regression into a package-wide test
			// timeout that hid every other result.
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				release()
				t.Fatal("the command never reached the blocked audit sink")
			}

			// Close the session while the start record is still blocked.
			agent.close()
			time.Sleep(20 * time.Millisecond)
			release()

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				starts, results, unknowns := 0, 0, 0
				if kind == auditKindFile {
					starts, results = rig.audit.fileCounts()
					unknowns = len(rig.audit.fileUnknownIDs())
				} else {
					starts, results = rig.audit.counts()
					unknowns = len(rig.audit.unknownIDs())
				}
				if starts == 1 && results == 0 && unknowns == 1 {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			if kind == auditKindFile {
				starts, results := rig.audit.fileCounts()
				t.Fatalf("file audit = %d starts / %d results / %d unknown, want 1/0/1", starts, results, len(rig.audit.fileUnknownIDs()))
			}
			starts, results := rig.audit.counts()
			t.Fatalf("command audit = %d starts / %d results / %d unknown, want 1/0/1", starts, results, len(rig.audit.unknownIDs()))
		})
	}
}

// TestAuditRecordsOfDifferentSessionsDoNotBlockEachOther pins the per-session
// audit lock: a start record held in the sink by one session (a slow disk
// fsync, which is what the durable write costs in production) must not stop
// another session's audit record from being persisted and acked. Sessions share
// only the pending bookkeeping lock, which no sink call is made under.
func TestAuditRecordsOfDifferentSessionsDoNotBlockEachOther(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	t.Cleanup(st.Stop)
	audit := &fakeAudit{}
	h, _ := newHandler(st, HandlerConfig{Audit: audit})

	sessA, err := st.Register(HostInfo{Hostname: "PC-A", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: wsHostPubkey})
	if err != nil {
		t.Fatalf("Register A: %v", err)
	}
	sessB, err := st.Register(HostInfo{Hostname: "PC-B", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOTHERKEY ws-host"})
	if err != nil {
		t.Fatalf("Register B: %v", err)
	}

	// Session A's start record reaches the sink and stays there, as a write
	// waiting on a slow fsync would.
	entered, release := audit.blockStartFor(sessA.ID)
	type outcome struct {
		closed bool
		err    error
	}
	doneA := make(chan outcome, 1)
	go func() {
		closed, err := h.beginAuditRecord(sessA.ID, auditKindCommand, 1, mustAuditRaw(t, auditPayload{Kind: auditKindCommand, Phase: "start", ID: 1, Text: "echo a"}))
		doneA <- outcome{closed, err}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("session A never reached the audit sink")
	}

	doneB := make(chan outcome, 1)
	go func() {
		closed, err := h.beginAuditRecord(sessB.ID, auditKindCommand, 1, mustAuditRaw(t, auditPayload{Kind: auditKindCommand, Phase: "start", ID: 1, Text: "echo b"}))
		doneB <- outcome{closed, err}
	}()
	select {
	case res := <-doneB:
		if res.err != nil {
			t.Fatalf("session B audit record: %v", res.err)
		}
		if res.closed {
			t.Fatal("session B reported closed while its session is live")
		}
	case <-time.After(2 * time.Second):
		release()
		t.Fatal("session B waited for session A's blocked audit write")
	}

	release()
	select {
	case res := <-doneA:
		if res.err != nil {
			t.Fatalf("session A audit record after release: %v", res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session A's record never completed after the sink was released")
	}
	if starts, _ := audit.counts(); starts != 2 {
		t.Fatalf("audit sink holds %d starts, want 2", starts)
	}
	// The gates are refcounted: once the records settle the map holds no entry
	// for either session, so long-running relays do not accumulate locks.
	h.mu.Lock()
	gates := len(h.auditGates)
	h.mu.Unlock()
	if gates != 0 {
		t.Fatalf("audit gate map holds %d entries after both records finished, want 0", gates)
	}
}

func mustAuditRaw(t *testing.T, p auditPayload) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal audit payload: %v", err)
	}
	return raw
}

// TestAuditStartAfterSessionCloseIsUnknownWithoutAck pins the ordering that
// the close race fix guarantees and the sweep alone cannot: a start record
// that becomes durable after the session already closed is marked unknown in
// the same step and is never acked, so a host cannot begin a transfer that no
// later sweep will finish. The peer stays readable, so a start ack is directly
// observable; there is no host connection to rescue the record either.
// newTestPeer wires a peer to a WebSocket client that stays readable, so
// relay-side writes are observable without a real host session.
func newTestPeer(t *testing.T) (wsPair, *peer) {
	t.Helper()
	relayCh := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := defaultUpgrader(w, r)
		if err != nil {
			return
		}
		relayCh <- ws
	}))
	t.Cleanup(srv.Close)
	client := dialWS(t, wsURL(srv, "/peer"))
	t.Cleanup(client.close)
	var relayWS *websocket.Conn
	select {
	case relayWS = <-relayCh:
	case <-time.After(3 * time.Second):
		t.Fatal("peer websocket was not upgraded")
	}
	fc := proto.NewFrameConn(relayWS)
	t.Cleanup(func() { _ = fc.Close("test") })
	return client, newPeer("test-peer", peerHost, fc, proto.NewDispatch(fc))
}

func TestAuditStartAfterSessionCloseIsUnknownWithoutAck(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	t.Cleanup(st.Stop)
	audit := &fakeAudit{}
	h, _ := newHandler(st, HandlerConfig{Audit: audit})

	sess, err := st.Register(HostInfo{Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: wsHostPubkey})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := st.Close(sess.ID, "test"); err != nil {
		t.Fatalf("Close: %v", err)
	}

	client, p := newTestPeer(t)

	raw, err := json.Marshal(auditPayload{Kind: auditKindFile, Phase: "start", ID: 9, Dir: "push", Path: "/srv/closed.bin"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	h.handleAuditFrame(sess.ID, p, context.Background(), raw)

	if got := audit.fileUnknownIDs(); len(got) != 1 || got[0] != 9 {
		t.Fatalf("file unknown ids = %v, want [9]", got)
	}
	if starts, results := audit.fileCounts(); starts != 1 || results != 0 {
		t.Fatalf("file audit = %d starts / %d results, want 1/0", starts, results)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if f, err := client.dispatch.ReadControl(ctx); err == nil {
		t.Fatalf("closed session still acked the start: %+v", f)
	}
}

// TestAuditAckFailureIsVisibleInLog covers the choice for a full urgent send
// queue: the ack cannot be dropped silently, so a failed write is logged with
// the session fingerprint and the frame identity instead of looking like an
// unexplained disconnect.
func TestAuditAckFailureIsVisibleInLog(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	t.Cleanup(st.Stop)
	audit := &fakeAudit{}
	h, _ := newHandler(st, HandlerConfig{Audit: audit})
	var logs bytes.Buffer
	h.logger = log.New(&logs, "", 0)

	sess, err := st.Register(HostInfo{Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: wsHostPubkey})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_, p := newTestPeer(t)
	_ = p.dispatch.Close()

	raw, err := json.Marshal(auditPayload{Kind: auditKindFile, Phase: "start", ID: 4, Dir: "push", Path: "/srv/x.bin"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	h.handleAuditFrame(sess.ID, p, context.Background(), raw)

	if !strings.Contains(logs.String(), "audit start ack failed") {
		t.Fatalf("failed ack was not logged: %q", logs.String())
	}
	if starts, _ := audit.fileCounts(); starts != 1 {
		t.Fatalf("start records = %d, want 1", starts)
	}
}

// TestFileResultClearsPendingRecord pins the relay's in-flight bookkeeping
// for a settled file transfer: the session's pending set must be empty again
// once the result is persisted. The chain test (relay_test) can only see the
// audit line, so a relay that kept the pending entry would still pass it while
// its 64-record per-session budget leaked one record per transfer. An
// interrupted transfer reports its result as status "unknown" (the host sends
// it when the handle is cleaned up), and that result must release the record
// exactly like a completed one.
func TestFileResultClearsPendingRecord(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	sessionID := reg.SessionID
	pending := func() int {
		rig.handler.mu.Lock()
		defer rig.handler.mu.Unlock()
		return len(rig.handler.pending[sessionID])
	}

	start := auditPayload{Kind: auditKindFile, Phase: "start", ID: 21, Dir: "push", Path: "/srv/interrupted.bin"}
	writeJSON(t, host.fc, proto.FrameCmd, start)
	if ack := readAck(t, host); ack.Kind != auditKindFile || ack.ID != 21 || ack.Phase != "start" {
		t.Fatalf("start ack = %+v", ack)
	}
	if got := pending(); got != 1 {
		t.Fatalf("pending records after the start = %d, want 1", got)
	}

	// The interrupted transfer reports an unknown result; the relay must drop
	// the in-flight record with it.
	result := auditPayload{Kind: auditKindFile, Phase: "result", ID: 21, Dir: "push", Path: "/srv/interrupted.bin", Status: "unknown", Reason: "传输被中断"}
	writeJSON(t, host.fc, proto.FrameCmd, result)
	if ack := readAck(t, host); ack.Kind != auditKindFile || ack.ID != 21 || ack.Phase != "result" {
		t.Fatalf("result ack = %+v", ack)
	}
	if got := pending(); got != 0 {
		t.Fatalf("pending records after the result = %d, want 0", got)
	}
}

// TestAuditStartRefusedWhenPendingLimitReached covers the per-session pending
// cap: once a session has the maximum outstanding starts, a new start is
// refused before it is persisted, and the refusal reaches the host as an
// audit error instead of being silently dropped.
func TestAuditStartRefusedWhenPendingLimitReached(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	t.Cleanup(st.Stop)
	audit := &fakeAudit{}
	h, _ := newHandler(st, HandlerConfig{Audit: audit})
	sess, err := st.Register(HostInfo{Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: wsHostPubkey})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	h.mu.Lock()
	h.pending[sess.ID] = make(map[pendingKey]struct{}, maxPendingFilesPerSession)
	for i := 0; i < maxPendingFilesPerSession; i++ {
		h.pending[sess.ID][pendingKey{kind: auditKindFile, id: uint64(1000 + i)}] = struct{}{}
	}
	h.mu.Unlock()

	client, p := newTestPeer(t)
	raw, err := json.Marshal(auditPayload{Kind: auditKindFile, Phase: "start", ID: 1, Dir: "push", Path: "/srv/one-too-many.bin"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	h.handleAuditFrame(sess.ID, p, context.Background(), raw)

	if starts, _ := audit.fileCounts(); starts != 0 {
		t.Fatalf("refused start was persisted (%d records)", starts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f, err := client.dispatch.ReadControl(ctx)
	if err != nil {
		t.Fatalf("host did not receive the refusal: %v", err)
	}
	if f.Type != proto.FrameCmdError {
		t.Fatalf("refusal frame = %q, want %q", f.Type, proto.FrameCmdError)
	}
	var refusal struct {
		Reason string `json:"reason"`
		Kind   string `json:"kind"`
		ID     uint64 `json:"id"`
	}
	if err := json.Unmarshal(f.JSON, &refusal); err != nil {
		t.Fatalf("decode refusal: %v", err)
	}
	// The per-session cap refusal names this specific start so the host can
	// refuse only this operation instead of hard-pausing the session; a
	// persistence failure stays the generic audit-unavailable outage.
	if refusal.Reason != "too-many-pending" || refusal.Kind != auditKindFile || refusal.ID != 1 {
		t.Fatalf("refusal payload = %+v, want reason too-many-pending for kind=file id=1", refusal)
	}
}

// TestCommandPendingLimitMatchesHostAdmission pins the per-session command
// pending cap at the host's own in-flight admission bound (64): a host that
// opens several shell channels concurrently must not be refused by the relay,
// while a misbehaving host is still bounded.
func TestCommandPendingLimitMatchesHostAdmission(t *testing.T) {
	if maxPendingCommandsPerSession < 64 {
		t.Fatalf("maxPendingCommandsPerSession = %d, want at least the host's 64 in-flight admission bound", maxPendingCommandsPerSession)
	}
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()
	_ = readFrame(t, host)

	for id := uint64(1); id <= maxPendingCommandsPerSession; id++ {
		writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: id, Text: "echo hi"})
		if ack := readAck(t, host); ack.Kind != auditKindCommand || ack.ID != id || ack.Phase != "start" {
			t.Fatalf("start %d ack = %+v", id, ack)
		}
	}
	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: maxPendingCommandsPerSession + 1, Text: "echo one too many"})
	if f := readFrame(t, host); f.Type != proto.FrameCmdError {
		t.Fatalf("start past the pending cap got %q, want cmd-error", f.Type)
	}
}

// TestTeardownSettlesPendingWithoutRequestHandlers calls the close subscriber
// directly, with no WebSocket handler goroutines alive, and checks the two
// things teardown owes a closing session: both peers get the close frame, and
// pending command/file starts are recorded as unknown. The bridged tests all
// go through live handlers, so deleting finishSession from teardown kept them
// green; this pins it without any request path.
func TestTeardownSettlesPendingWithoutRequestHandlers(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		RegisterBurst:   100,
		ClosedRetention: time.Minute,
	})
	t.Cleanup(st.Stop)
	audit := &fakeAudit{}
	h, _ := newHandler(st, HandlerConfig{Audit: audit})
	sess := openSession(t, st)

	host, hostConn := stubPeer(t, sess.ID, peerHost)
	agent, agentConn := stubPeer(t, sess.ID, peerAgent)
	if !h.addPeer(sess.ID, host) || !h.addPeer(sess.ID, agent) {
		t.Fatal("addPeer rejected a live session")
	}
	h.trackPending(sess.ID, auditKindCommand, 7, true)
	h.trackPending(sess.ID, auditKindFile, 9, true)

	h.teardown(sess.ID, "host-lost")

	waitCloseReasons(t, hostConn, "host-lost")
	waitCloseReasons(t, agentConn, "host-lost")
	if got := audit.unknownIDs(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("command unknown ids = %v, want [7]", got)
	}
	if got := audit.fileUnknownIDs(); len(got) != 1 || got[0] != 9 {
		t.Fatalf("file unknown ids = %v, want [9]", got)
	}
	h.mu.Lock()
	left := len(h.peers)
	h.mu.Unlock()
	if left != 0 {
		t.Fatalf("handler kept %d peer entries after teardown", left)
	}

	// Teardown is safe twice, and the second pass must not settle the same
	// pending ids again.
	h.teardown(sess.ID, "host-lost")
	if got := audit.unknownIDs(); len(got) != 1 {
		t.Fatalf("command unknown ids after second teardown = %v, want [7]", got)
	}
	if got := audit.fileUnknownIDs(); len(got) != 1 {
		t.Fatalf("file unknown ids after second teardown = %v, want [9]", got)
	}
}

// TestHostnameControlAndBidiStripped pins the hello hostname sanitisation at
// ingress: control characters and Unicode format (Cf) characters such as bidi
// overrides would let a hostile host visually disguise its machine name in the
// console approval list, the audit page and the audit JSONL. The stored value
// (which feeds all three) must be the sanitised form, while ordinary visible
// characters survive unchanged.
func TestHostnameControlAndBidiStripped(t *testing.T) {
	rig := newTestRig(t)
	host := dialWS(t, wsURL(rig.srv, "/ws/host"))
	defer host.close()
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname:   "web‮01\nFAKE\t​中 文",
		OS:         "windows",
		Arch:       "amd64",
		HostPubkey: wsHostPubkey,
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("hello with control/bidi hostname got %q, want registered", f.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	sess, ok := rig.store.Get(reg.SessionID)
	if !ok {
		t.Fatal("hello did not register a session")
	}
	const want = "web01FAKE中 文"
	if sess.Hostname != want {
		t.Fatalf("stored hostname = %q, want sanitised %q", sess.Hostname, want)
	}
}

// TestHostnameVisibleCharactersPreserved keeps the sanitiser from being a
// blanket whitelist that mangles ordinary hostnames (ASCII, CJK, dots, dashes).
func TestHostnameVisibleCharactersPreserved(t *testing.T) {
	const name = "DESKTOP-ABC_123.中 文.example"
	rig := newTestRig(t)
	host := dialWS(t, wsURL(rig.srv, "/ws/host"))
	defer host.close()
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname:   name,
		OS:         "windows",
		Arch:       "amd64",
		HostPubkey: wsHostPubkey,
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("hello got %q, want registered", f.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	sess, _ := rig.store.Get(reg.SessionID)
	if sess.Hostname != name {
		t.Fatalf("stored hostname = %q, want unchanged %q", sess.Hostname, name)
	}
}

// TestHelloOSArchVersionSanitised extends the hostname hygiene to the other
// hello display fields: os, arch and version come from the same untrusted
// host, reach the store as-is, and os/arch is rendered by the console's
// 系统 column. They must go through the same control/Cf cleanup as hostname.
func TestHelloOSArchVersionSanitised(t *testing.T) {
	rig := newTestRig(t)
	host := dialWS(t, wsURL(rig.srv, "/ws/host"))
	defer host.close()
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname:   "PC-BIDI",
		OS:         "windows‮\nFAKE",
		Arch:       "amd64 \t",
		Version:    "1.2.3​\r\n",
		HostPubkey: wsHostPubkey,
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("hello with control/bidi os/arch/version got %q, want registered", f.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	sess, ok := rig.store.Get(reg.SessionID)
	if !ok {
		t.Fatal("hello did not register a session")
	}
	if sess.OS != "windowsFAKE" {
		t.Fatalf("stored os = %q, want sanitised %q", sess.OS, "windowsFAKE")
	}
	if sess.Arch != "amd64" {
		t.Fatalf("stored arch = %q, want sanitised %q", sess.Arch, "amd64")
	}
	if sess.Version != "1.2.3" {
		t.Fatalf("stored version = %q, want sanitised %q", sess.Version, "1.2.3")
	}
}

// TestRegisteredAdvertisesFileAuditCapability pins the relay side of the
// file-audit negotiation (item 225 条目 6): the registered frame must echo the
// relay's own capabilities so a new host can probe file-audit support before
// sending a kind:"file" frame. Removing the echo turns this red
// (fault-injection run recorded in the PR/worker report).
func TestRegisteredAdvertisesFileAuditCapability(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	if !proto.HasCapability(reg.Capabilities, proto.CapabilityFileAudit) {
		t.Fatalf("registered capabilities = %v, want %q (hosts refuse the file family without it)",
			reg.Capabilities, proto.CapabilityFileAudit)
	}
	// The handshake stays otherwise intact: code + session_id are present. The
	// failure line names the missing fields only - registeredPayload carries the
	// pairing code, so the payload must never be formatted into a log.
	if reg.Code == "" || reg.SessionID == "" {
		t.Fatalf("registered lost its payload fields alongside the new one: codeMissing=%v sessionIDMissing=%v",
			reg.Code == "", reg.SessionID == "")
	}
}

// TestFileAuditNotGatedOnHostHelloCapability pins the other compatibility
// direction: a new relay must never refuse an old host for not declaring
// proto.CapabilityFileAudit in its hello. File frames are routed by the frame
// kind exactly as before, and the session stays usable, whichever hello the
// host sent (no capabilities at all — the released old host — or the pong-only
// and the full declaration).
func TestFileAuditNotGatedOnHostHelloCapability(t *testing.T) {
	for _, caps := range [][]string{nil, {proto.CapabilityPong}, {proto.CapabilityPong, proto.CapabilityFileAudit}} {
		t.Run(strings.Join(append([]string{"hello"}, caps...), "+"), func(t *testing.T) {
			rig := newTestRig(t)
			host := dialWS(t, wsURL(rig.srv, "/ws/host"))
			defer host.close()
			writeJSON(t, host.fc, proto.FrameHello, helloPayload{
				Hostname: "PC-OLD", OS: "windows", Arch: "amd64", Version: "test",
				HostPubkey: wsHostPubkey, Capabilities: caps,
			})
			f := readFrame(t, host)
			if f.Type != proto.FrameRegistered {
				t.Fatalf("hello %v got %q, want registered (the relay must serve the host either way)", caps, f.Type)
			}
			writeJSON(t, host.fc, proto.FrameCmd, auditPayload{
				Kind: auditKindFile, Phase: "start", ID: 3, Dir: "push", Path: "/srv/old-host.bin",
			})
			if ack := readAck(t, host); ack.Kind != auditKindFile || ack.ID != 3 || ack.Phase != "start" {
				t.Fatalf("file ack = %+v, want (file, 3, start) regardless of the hello declaration", ack)
			}
			writeJSON(t, host.fc, proto.FrameCmd, auditPayload{
				Kind: auditKindFile, Phase: "result", ID: 3, Dir: "push",
				Path: "/srv/old-host.bin", Status: "completed",
			})
			if ack := readAck(t, host); ack.Kind != auditKindFile || ack.ID != 3 || ack.Phase != "result" {
				t.Fatalf("file result ack = %+v", ack)
			}
			if starts, results := rig.audit.fileCounts(); starts != 1 || results != 1 {
				t.Fatalf("file audit = %d starts / %d results, want 1/1 (routed by the frame kind)", starts, results)
			}
			// The session is usable: a command frame after the file pair still
			// acks (nothing about the hello closed the audit path).
			writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 1, Text: "echo hi"})
			if ack := readAck(t, host); ack.Kind != auditKindCommand || ack.ID != 1 {
				t.Fatalf("command ack = %+v", ack)
			}
		})
	}
}

// syncWriter is a bytes.Buffer behind a mutex: the handler goroutine logs
// while the test reads the captured lines.
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) lines() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Split(w.buf.String(), "\n")
}

// TestRegistrationLogRecordsNegotiatedCapabilities pins the relay-side
// visibility half of the negotiation outcome (review X2) and, since review
// Y6, that the log line and the wire frame describe the same advertisement:
// the line's boolean must equal what the registered payload actually carried
// (the list that went out on the wire), so a send site that drops the field
// cannot leave the log claiming an advertisement the host never received.
// Only capability names may appear - the registered payload carries the
// pairing code, so a line containing it (or any code-shaped token) would
// violate the log red line.
func TestRegistrationLogRecordsNegotiatedCapabilities(t *testing.T) {
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	t.Cleanup(st.Stop)
	logged := &syncWriter{}
	handler, mux := newHandler(st, HandlerConfig{Audit: &fakeAudit{}})
	handler.logger = log.New(logged, "", 0)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	host, reg := registerHostOn(t, srv, wsHostPubkey)
	defer host.close()
	if reg.Code == "" {
		t.Fatal("fixture did not register")
	}
	wantAdvertised := proto.HasCapability(reg.Capabilities, proto.CapabilityFileAudit)
	var hits int
	var loggedValue string
	for _, line := range logged.lines() {
		if strings.Contains(line, proto.CapabilityFileAudit) {
			hits++
			if strings.Contains(line, reg.Code) {
				t.Errorf("registration log line carries the pairing code: %q", line)
			}
			// The line reports the advertised boolean; capture it for the
			// same-source cross-check against the wire frame below.
			if i := strings.LastIndex(line, "="); i >= 0 {
				loggedValue = strings.TrimSpace(line[i+1:])
			}
		}
	}
	if hits != 1 {
		t.Fatalf("registration lines naming the file-audit capability = %d, want exactly 1", hits)
	}
	if loggedValue != fmt.Sprintf("%t", wantAdvertised) {
		t.Fatalf("log line advertises %q while the registered frame carried file-audit=%v (the log and the wire must describe the same advertisement)",
			loggedValue, wantAdvertised)
	}
	if !wantAdvertised {
		t.Fatal("the fixture relay should advertise file-audit in its registered frame")
	}
}

// registerHostOn runs the host handshake against an arbitrary relay server and
// returns the pair with the registered payload.
func registerHostOn(t *testing.T, srv *httptest.Server, pubkey string) (wsPair, registeredPayload) {
	t.Helper()
	host := dialWS(t, wsURL(srv, "/ws/host"))
	writeJSON(t, host.fc, proto.FrameHello, helloPayload{
		Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: pubkey,
		Capabilities: []string{proto.CapabilityPong},
	})
	f := readFrame(t, host)
	if f.Type != proto.FrameRegistered {
		t.Fatalf("got %q, want registered", f.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	return host, reg
}
