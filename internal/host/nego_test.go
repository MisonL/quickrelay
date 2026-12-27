package host

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

// Negotiation tests for the file-audit frame family (item 225 条目 6).
//
// The double in this file models the pre-kind-routing relay: every audit frame
// goes through the command pipeline, so a kind:"file" start lands as a command
// record with empty text and its ack carries no kind, making a file begin wait
// out the audit timeout and softly pause the whole session. The host must refuse
// the file family during the handshake - on the evidence that the relay did not
// declare the file-audit capability - before sending anything, while commands
// keep working. The handshake cannot tell that relay apart from one that routes
// file frames correctly but does not advertise the capability (see
// proto.CapabilityFileAudit); both are refused, and no test here claims to know
// which one it talked to.
//
// These tests speak to observable behavior (error text, wire frames, pause
// state) rather than internals. They do not compile against the pre-negotiation
// code: the refusal sentinel, SupportsFileAudit and the capability constants
// only exist in the negotiated build, so dropping this file onto 82b15dd fails
// to build and proves nothing. Reproducing the old failure means keeping these
// interfaces and mutating the negotiation away (disable the probe so the file
// family goes out ungated).

// legacyRelay is a test double of a relay that predates file-audit kind
// routing: the registered frame carries only code + session_id (no
// capabilities), every audit frame is recorded as a command, and acks carry
// only {id, phase}.
type legacyRelay struct {
	mu     sync.Mutex
	frames []proto.Frame // every FrameCmd received, in order
}

type legacyAuditFrame struct {
	Kind  string `json:"kind"`
	Phase string `json:"phase"`
	ID    uint64 `json:"id"`
	Text  string `json:"text"`
}

func (r *legacyRelay) auditFrames() []legacyAuditFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]legacyAuditFrame, 0, len(r.frames))
	for _, f := range r.frames {
		var rec legacyAuditFrame
		if err := json.Unmarshal(f.JSON, &rec); err != nil {
			panic("legacy relay: undecodable audit frame: " + err.Error())
		}
		out = append(out, rec)
	}
	return out
}

// relayDoubleOpts configures the handshake the host probes. sendCapsField
// decides whether the registered frame carries the capabilities key at all: a
// relay from before that key sends no key, which is the case the host must
// treat as "not declared". caps is only read when the field is present, so an
// explicit []string{proto.CapabilityPong} models a relay that declares other
// capabilities but not this one. kindAcks selects modern kind-bearing
// acknowledgements. sendSecond/secondCaps make the double push a second
// registered frame after the handshake, to pin that the decision is made once.
type relayDoubleOpts struct {
	caps          []string
	sendCapsField bool
	kindAcks      bool
	secondCaps    []string
	sendSecond    bool
}

func (o relayDoubleOpts) registeredJSON() []byte {
	payload := map[string]any{"code": "ABC-1234", "session_id": "double-session"}
	if o.sendCapsField {
		caps := o.caps
		if caps == nil {
			caps = []string{}
		}
		payload["capabilities"] = caps
	}
	raw, _ := json.Marshal(payload)
	return raw
}

// startCapRelay runs the shared relay double: it records every FrameCmd and
// answers with either an old (kind-less) or a modern (kind-bearing) ack.
func startCapRelay(t *testing.T, opts relayDoubleOpts) (*legacyRelay, *httptest.Server) {
	t.Helper()
	rel := &legacyRelay{}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/host", func(w http.ResponseWriter, req *http.Request) {
		ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		fc := proto.NewFrameConn(ws)
		ctx := context.Background()
		// Read the hello frame (payload not validated: the relay's own reply is
		// what the host probes, and the host's declaration gates nothing today).
		if _, err := fc.ReadFrame(ctx); err != nil {
			return
		}
		if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameRegistered, JSON: opts.registeredJSON()}); err != nil {
			return
		}
		if opts.sendSecond {
			second := relayDoubleOpts{caps: opts.secondCaps, sendCapsField: true}
			if opts.secondCaps == nil {
				second = relayDoubleOpts{sendCapsField: false}
			}
			if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameRegistered, JSON: second.registeredJSON()}); err != nil {
				return
			}
		}
		for {
			f, err := fc.ReadFrame(ctx)
			if err != nil {
				return
			}
			if f.Type != proto.FrameCmd {
				continue
			}
			var rec legacyAuditFrame
			if err := json.Unmarshal(f.JSON, &rec); err != nil {
				continue
			}
			rel.mu.Lock()
			rel.frames = append(rel.frames, f)
			rel.mu.Unlock()
			ack := map[string]any{"id": rec.ID, "phase": rec.Phase}
			if opts.kindAcks {
				// Modern ack: carries the kind so the host matches it to the
				// right (kind, id) waiter.
				kind := rec.Kind
				if kind == "" {
					kind = "command"
				}
				ack["kind"] = kind
			}
			raw, _ := json.Marshal(ack)
			if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAck, JSON: raw}); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return rel, srv
}

func startLegacyRelay(t *testing.T) (*legacyRelay, *httptest.Server) {
	t.Helper()
	// Pre-file-audit relay: no capabilities field, no kind in the acks.
	return startCapRelay(t, relayDoubleOpts{})
}

func legacyConn(t *testing.T) (*Conn, *legacyRelay, *auditGate) {
	t.Helper()
	rel, srv := startLegacyRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, err := Connect(ctx, Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect to legacy relay: %v", err)
	}
	t.Cleanup(conn.Close)
	gate := newAuditGate(conn, 200*time.Millisecond)
	pumpCtx, pumpCancel := context.WithCancel(context.Background())
	t.Cleanup(pumpCancel)
	go gate.RunAcks(pumpCtx)
	return conn, rel, gate
}

// TestFileFamilyRefusedAgainstLegacyRelay is the item-225-6 acceptance test:
// against an old relay the host must refuse push/pull and destructive file
// operations with a readable upgrade hint, before any file frame leaves; the
// session must not enter the audit-outage pause path; commands must keep
// working; and no transfer slot may leak.
func TestFileFamilyRefusedAgainstLegacyRelay(t *testing.T) {
	conn, rel, gate := legacyConn(t)
	ctx := context.Background()

	// 1. push/pull refused with a readable Chinese hint naming the server
	// upgrade. (The ungated behavior this guards - the begin waiting out the
	// ack timeout and reporting 审计通道不可用 instead - is only reproducible
	// by keeping these interfaces and mutating the negotiation away, as the
	// file header says: 82b15dd does not even compile this file.)
	start := time.Now()
	id, err := gate.BeginFile(ctx, "push", "/srv/data.bin")
	elapsed := time.Since(start)
	if err == nil {
		t.Errorf("BeginFile against the legacy relay succeeded (id %d), want a refusal", id)
	} else if !strings.Contains(err.Error(), "升级") {
		t.Errorf("BeginFile error = %q, want a readable hint that names upgrading the server", err)
	}
	if id != 0 {
		t.Errorf("refused BeginFile returned id %d, want 0", id)
	}

	// 2. destructive file commands refused the same way.
	if _, err := gate.BeginFileCmd(ctx, "remove", "/srv/gone", ""); err == nil {
		t.Error("BeginFileCmd against the legacy relay succeeded, want a refusal")
	} else if !strings.Contains(err.Error(), "升级") {
		t.Errorf("BeginFileCmd error = %q, want the upgrade hint", err)
	}

	// 3. Order the sample with one command round-trip before reading the frame
	// list: ackBarrier waits until the double has recorded the barrier frames in
	// stream order, and a single reader appends in read order, so everything the
	// refusals leaked earlier is in the list by then (a bare snapshot right after
	// BeginFile races the recorder goroutine - the list is written on the
	// double's side, not the test's).
	ackBarrier(t, rel, gate, 9101)
	// No kind:"file" frame may reach the relay at all: the old relay would
	// mis-record it as a command with empty text.
	for _, rec := range rel.auditFrames() {
		if rec.Kind == "file" {
			t.Errorf("a file audit frame reached the legacy relay (kind %q phase %q id %d)",
				rec.Kind, rec.Phase, rec.ID)
		}
	}

	// 4. The refusals must not run through the ack timeout (no 200ms stall
	// per attempt, refused before any send) and must not pause the session.
	if elapsed >= 150*time.Millisecond {
		t.Errorf("BeginFile took %v, want an immediate refusal (timeout is %v)", elapsed, gate.timeout)
	}
	if conn.AuditFailed() {
		t.Error("refusing the file family must not mark the audit channel failed")
	}
	gate.mu.Lock()
	stillPaused := gate.paused
	gate.mu.Unlock()
	if stillPaused {
		t.Error("refusing the file family must not pause the audit gate")
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Errorf("refused file begins leaked %d transfer slots", got)
	}
	if err := conn.Err(); err != nil {
		t.Errorf("session ended after the file refusals: %v", err)
	}

	// 5. The command family keeps working on the same session: begin and
	// result both settle on the legacy (kind-less) acks.
	if !gate.begin(ctx, 1, "echo ok") {
		t.Error("command begin failed against the legacy relay, commands must stay usable")
	}
	if !gate.result(ctx, 1, 0) {
		t.Error("command result was not acknowledged against the legacy relay")
	}
	// And file operations stay refused (not just "paused"): the refusal is a
	// negotiation outcome, not a transient outage.
	if _, err := gate.BeginFile(ctx, "pull", "/srv/again"); err == nil {
		t.Error("second BeginFile against the legacy relay succeeded, want the same refusal")
	} else if !errors.Is(err, errFileAuditUnsupportedRelay) {
		t.Errorf("BeginFile error = %v, want errFileAuditUnsupportedRelay (a refusal, not an audit outage)", err)
	}
	if errors.Is(errFileAuditUnsupportedRelay, errAuditUnavailable) || errors.Is(err, errAuditUnavailable) {
		t.Error("the legacy-relay refusal must not be the audit-outage sentinel (callers would treat it as a pause)")
	}

	// 6. The second refusal needs the same ordering proof as the first one
	// (review Y15): the barrier round-trip at step 3 only orders the frames
	// that existed before it. A leak written by the refusal reached here is
	// still in flight when step 3 reads the table, so barrier again with a new
	// id and re-read the whole list. Injecting a synthetic kind:"file" frame
	// into the refusal branch (path /srv/again) is the mutation this step
	// makes load-bearing: without it the case stayed green under the leak.
	ackBarrier(t, rel, gate, 9105)
	for _, rec := range rel.auditFrames() {
		if rec.Kind == "file" {
			t.Errorf("a file audit frame reached the legacy relay after the second refusal (kind %q phase %q id %d)",
				rec.Kind, rec.Phase, rec.ID)
		}
	}
}

// TestFileFamilyWorksWhenRelayAdvertises covers the "new host + new relay"
// leg: when the relay echoes proto.CapabilityFileAudit in its registered
// frame, the host's gate allows file operations and the whole two-phase audit
// runs exactly as before this feature (a file frame leaves, the kind-bearing
// ack settles the begin and the result). This is also the case that must stay
// red if the host-side probe is removed, proving the probe is load-bearing.
func TestFileFamilyWorksWhenRelayAdvertises(t *testing.T) {
	rel, srv := startAdvertisingRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := Connect(ctx, Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	if !conn.SupportsFileAudit() {
		t.Fatal("host must treat a relay that advertises file-audit as capable")
	}
	gate := newAuditGate(conn, time.Second)
	pumpCtx, pumpCancel := context.WithCancel(ctx)
	defer pumpCancel()
	go gate.RunAcks(pumpCtx)

	// BeginFile must actually send the file start frame now (it is allowed).
	id, err := gate.BeginFile(ctx, "push", "/srv/data.bin")
	if err != nil {
		t.Fatalf("BeginFile against an advertising relay: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	var sawStart bool
	for !sawStart && time.Now().Before(deadline) {
		for _, rec := range rel.auditFrames() {
			if rec.Kind == "file" && rec.Phase == "start" && rec.ID == id {
				sawStart = true
			}
		}
		if !sawStart {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !sawStart {
		t.Fatalf("no file start frame for id %d reached the advertising relay (%d audit frames recorded)",
			id, len(rel.auditFrames()))
	}
	gate.mu.Lock()
	pausedNow := gate.paused
	gate.mu.Unlock()
	if pausedNow {
		t.Fatal("the gate must not pause when the relay acks file frames by kind")
	}
	if !gate.FinishFile(ctx, id, "push", "/srv/data.bin", 10, "deadbeef", "", "completed", "") {
		t.Fatal("FinishFile was not acknowledged by the advertising relay")
	}
}

// TestNewHostHelloAdvertisesPongOnly pins the host hello's capability set
// after review X8: pong is what the heartbeat negotiation reads; file-audit is
// deliberately NOT declared in hello. No relay-side decision consumes that
// declaration (the host's own probe is the relay's registered echo only), and
// advertising an unconsumed capability adds wire surface a future relay could
// start refusing hosts for lacking. A new relay must never refuse a host for
// lacking file-audit in hello - there is nothing to lack now.
func TestNewHostHelloAdvertisesPongOnly(t *testing.T) {
	helloCaps, srv := startHelloCapturingRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := Connect(ctx, Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if caps, raw := helloCaps(); caps != nil {
			// Bare wire literals (review X7): the assertions that pin the
			// wire spelling itself. Every constant-mediated check above or
			// elsewhere stays green when proto.CapabilityPong's value is
			// renamed (the tests would follow the constant); these strings do
			// not, because they are what the protocol promises.
			if !strings.Contains(string(raw), `"pong"`) {
				t.Fatalf("host hello wire bytes no longer spell the %q capability (raw hello not printed)", proto.CapabilityPong)
			}
			if proto.HasCapability(caps, proto.CapabilityFileAudit) {
				t.Fatalf("host hello capabilities = %v, want no %q declaration without a consumer", caps, proto.CapabilityFileAudit)
			}
			if !proto.HasCapability(caps, proto.CapabilityPong) {
				t.Fatalf("host hello capabilities = %v, the pong declaration must stay", caps)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the relay double never captured a hello frame")
}

// startHelloCapturingRelay answers the handshake like a modern relay and
// exposes the hello payload's declared capabilities.
func startHelloCapturingRelay(t *testing.T) (func() (caps []string, raw []byte), *httptest.Server) {
	t.Helper()
	var mu sync.Mutex
	var caps []string
	var rawHello []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/host", func(w http.ResponseWriter, req *http.Request) {
		ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		fc := proto.NewFrameConn(ws)
		ctx := context.Background()
		f, err := fc.ReadFrame(ctx)
		if err != nil {
			return
		}
		var hello struct {
			Capabilities []string `json:"capabilities"`
		}
		_ = json.Unmarshal(f.JSON, &hello)
		mu.Lock()
		caps = hello.Capabilities
		rawHello = append([]byte(nil), f.JSON...)
		mu.Unlock()
		reg, _ := json.Marshal(map[string]any{
			"code": "ABC-1234", "session_id": "modern-session",
			"capabilities": []string{proto.CapabilityFileAudit},
		})
		if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameRegistered, JSON: reg}); err != nil {
			return
		}
		// Drain until the client disconnects so the handler (and with it the
		// httptest server close) never outlives the connection.
		for {
			if _, err := fc.ReadFrame(ctx); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return func() ([]string, []byte) {
		mu.Lock()
		defer mu.Unlock()
		return caps, rawHello
	}, srv
}

// TestConnectReadsFileAuditFromRealRelay negotiates against the REAL relay
// handler (internal/relay), not a double: the registered frame the relay
// actually writes must carry the capability, so a new host connected to a new
// relay behaves exactly as before this feature. Removing the relay's echo
// turns this red (fault-injection run recorded in the PR/worker report).
func TestConnectReadsFileAuditFromRealRelay(t *testing.T) {
	_, srv := startRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := Connect(ctx, Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	if !conn.SupportsFileAudit() {
		t.Fatal("the real relay's registered frame must advertise file-audit support")
	}
}

// startAdvertisingRelay is a relay double whose registered frame echoes
// proto.CapabilityFileAudit and whose acks carry the kind, matching a
// post-file-audit relay.
func startAdvertisingRelay(t *testing.T) (*legacyRelay, *httptest.Server) {
	t.Helper()
	return startCapRelay(t, relayDoubleOpts{
		caps: []string{proto.CapabilityFileAudit}, sendCapsField: true, kindAcks: true,
	})
}

// TestOldHostToleratesNewRegisteredField proves the compatibility claim for
// requirement 3c against the real wire: an OLD host (hello without the
// capabilities field, registered decoded into the pre-feature Code/SessionID-
// only struct - git 272db58/bca08d3/82b15dd shape, encoding/json ignores
// unknown fields) is served unchanged by the REAL relay handler. The payload
// is captured as the relay actually marshalled it, so the extra
// capabilities key on the wire is asserted too, not assumed: a send site that
// drops the field (Capabilities: nil, which omitempty hides) turns this red.
// The payload carries the pairing code: it is never formatted into any
// message.
func TestOldHostToleratesNewRegisteredField(t *testing.T) {
	type oldRegisteredPayload struct {
		Code      string `json:"code"`
		SessionID string `json:"session_id"`
	}
	_, srv := startRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsBase(srv)+"/ws/host", nil)
	if err != nil {
		t.Fatalf("dial the real relay as an old host: %v", err)
	}
	defer ws.CloseNow()
	fc := proto.NewFrameConn(ws)
	hello, err := json.Marshal(map[string]string{
		"hostname": "old-host", "os": "linux", "arch": "amd64",
		"version": "0.9", "host_pubkey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIforTest",
	})
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	f, err := fc.ReadFrame(ctx)
	if err != nil {
		t.Fatalf("read the relay's first reply: %v", err)
	}
	if f.Type != proto.FrameRegistered {
		t.Fatalf("first frame type = %q, want registered (no payload printed: it carries the pairing code)", f.Type)
	}
	if !strings.Contains(string(f.JSON), `"capabilities"`) {
		t.Fatal("the real relay's registered frame no longer carries the capabilities key on the wire")
	}
	// Bare wire literal (review X7): the registered frame must spell the
	// capability as "file-audit" on the wire itself. Every other assertion in
	// these tests reads the value through proto.CapabilityFileAudit, so a
	// constant rename stays green without this line.
	if !strings.Contains(string(f.JSON), `"file-audit"`) {
		t.Fatal("the real relay's registered frame no longer spells the file-audit capability on the wire")
	}
	var old oldRegisteredPayload
	if err := json.Unmarshal(f.JSON, &old); err != nil {
		t.Fatalf("old host decode of the relay's registered payload failed: %v", err)
	}
	if old.Code == "" || old.SessionID == "" {
		t.Fatalf("old host lost fields: codeMissing=%v sessionIDMissing=%v",
			old.Code == "", old.SessionID == "")
	}
}

// fileAuditStub is a durable-enough relay.AuditWriter for handshake-level
// tests: it records counts and accepts everything, so the relay acks the way
// the production sink does without touching the filesystem.
type fileAuditStub struct {
	mu          sync.Mutex
	fileStarts  int
	fileResults int
}

func (a *fileAuditStub) RecordCommandStart(sessionID string, payload json.RawMessage) error {
	return nil
}
func (a *fileAuditStub) RecordCommandResult(sessionID string, payload json.RawMessage) error {
	return nil
}
func (a *fileAuditStub) RecordCommandUnknown(sessionID string, commandID uint64) error { return nil }
func (a *fileAuditStub) RecordFileStart(sessionID string, payload json.RawMessage) error {
	a.mu.Lock()
	a.fileStarts++
	a.mu.Unlock()
	return nil
}
func (a *fileAuditStub) RecordFileResult(sessionID string, payload json.RawMessage) error {
	a.mu.Lock()
	a.fileResults++
	a.mu.Unlock()
	return nil
}
func (a *fileAuditStub) RecordFileUnknown(sessionID string, fileID uint64) error { return nil }

func (a *fileAuditStub) counts() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.fileStarts, a.fileResults
}

// TestLegacyHelloHostCompletesFileAuditWithRealRelay is the requirement-3a
// host-code case: a host whose hello carries no capability declarations at
// all - the oldest released shape, predating even the capabilities field
// (helloPayload omits it when empty) - still completes a full file audit
// against the real relay, because the gate decision comes from the relay's
// registered echo, never from the host's own declaration, and the relay never
// gates on it. The hello is injected through Config.helloCapabilities instead
// of rewriting a production global (review X9). Removing the host-side probe
// turns this red (fault-injection run recorded in the PR/worker report).
func TestLegacyHelloHostCompletesFileAuditWithRealRelay(t *testing.T) {
	st := relay.NewStore(relay.Config{
		SessionTTL: time.Minute,
		TokenTTL:   time.Minute,
	})
	audit := &fileAuditStub{}
	hand := relay.NewHandler(st, audit)
	srv := httptest.NewServer(hand)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, err := Connect(ctx, Config{
		ServerURL: srv.URL, WakeBudget: 5 * time.Second,
		// An empty (non-nil) list omits the capabilities field from hello
		// (omitempty), the oldest released hello shape; nil would select the
		// production set instead.
		helloCapabilities: []string{},
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	if !conn.SupportsFileAudit() {
		t.Fatal("the host probe must follow the relay's advertisement, not the host's own hello")
	}
	gate := newAuditGate(conn, 2*time.Second)
	go gate.RunAcks(ctx)

	id, err := gate.BeginFile(ctx, "push", "/srv/legacy-host.bin")
	if err != nil {
		t.Fatalf("BeginFile against the real relay with an old-style hello: %v", err)
	}
	if !gate.FinishFile(ctx, id, "push", "/srv/legacy-host.bin", 7, "abc", "", "completed", "") {
		t.Fatal("FinishFile was not acknowledged by the real relay")
	}
	if starts, results := audit.counts(); starts != 1 || results != 1 {
		t.Fatalf("relay file audit = %d starts / %d results, want 1/1", starts, results)
	}
	if conn.AuditFailed() {
		t.Fatal("a completed file audit must not flag the audit channel failed")
	}
}

// capConn connects to a configured relay double and returns the live session,
// the frame recorder and a gate whose ack pump is running.
func capConn(t *testing.T, opts relayDoubleOpts, timeout time.Duration) (*Conn, *legacyRelay, *auditGate) {
	t.Helper()
	return capConnFlag(t, opts, timeout, false)
}

// capConnFlag is capConn with the --allow-legacy-file-audit opt-in made
// explicit, so the same double can be driven under both gate decisions.
func capConnFlag(t *testing.T, opts relayDoubleOpts, timeout time.Duration, allowLegacy bool) (*Conn, *legacyRelay, *auditGate) {
	t.Helper()
	rel, srv := startCapRelay(t, opts)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, err := Connect(ctx, Config{
		ServerURL: srv.URL, WakeBudget: 5 * time.Second,
		AllowLegacyFileAudit: allowLegacy,
	})
	if err != nil {
		t.Fatalf("connect to relay double: %v", err)
	}
	t.Cleanup(conn.Close)
	gate := newAuditGate(conn, timeout)
	pumpCtx, pumpCancel := context.WithCancel(context.Background())
	t.Cleanup(pumpCancel)
	go gate.RunAcks(pumpCtx)
	return conn, rel, gate
}

// waitForFileStart blocks until the double has recorded a file start frame for
// id, so a permitted begin is proven on the wire and not just in the return
// value.
func waitForFileStart(t *testing.T, rel *legacyRelay, id uint64, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, rec := range rel.auditFrames() {
			if rec.Kind == "file" && rec.Phase == "start" && rec.ID == id {
				return true
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// ackBarrier runs one command start+result round-trip on the same connection and
// then waits until the double has recorded both of those frames. It replaces a
// settle delay as the ordering proof: the double appends on its single reader
// goroutine in the order it reads the stream, so once the barrier's own frames are
// in the list, every frame the host wrote before them is in the list too. That is
// what turns a rel.auditFrames() sample taken after this call into a checked fact
// instead of a race against the recorder goroutine. The wait is bounded by a
// deadline (a frame that never gets recorded is a fixture bug, not a slow
// machine), and the helper asserts the barrier pair was recorded in stream order:
// the ordering property the proof leans on is checked here rather than asserted in
// a comment about the fixture.
func ackBarrier(t *testing.T, rel *legacyRelay, gate *auditGate, id uint64) {
	t.Helper()
	ctx := context.Background()
	if !gate.begin(ctx, id, "ack barrier") {
		t.Fatalf("barrier command %d begin was not acknowledged", id)
	}
	if !gate.result(ctx, id, 0) {
		t.Fatalf("barrier command %d result was not acknowledged", id)
	}
	deadline := time.Now().Add(2 * time.Second)
	startIdx, resultIdx := -1, -1
	for time.Now().Before(deadline) {
		startIdx, resultIdx = -1, -1
		for i, rec := range rel.auditFrames() {
			if rec.ID != id {
				continue
			}
			switch rec.Phase {
			case "start":
				if startIdx < 0 {
					startIdx = i
				}
			case "result":
				if resultIdx < 0 {
					resultIdx = i
				}
			}
		}
		if startIdx >= 0 && resultIdx >= 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if startIdx < 0 || resultIdx < 0 {
		t.Fatalf("barrier command %d still not fully recorded 2s after its acks (start index %d, result index %d): "+
			"the frame list sampled after this barrier proves nothing", id, startIdx, resultIdx)
	}
	if startIdx > resultIdx {
		t.Fatalf("the double recorded barrier command %d out of stream order (start at index %d, result at %d): "+
			"the barrier is only an ordering proof if records are appended in read order", id, startIdx, resultIdx)
	}
}

// decisionStabilityWindow bounds how long a test keeps re-asserting the verdict
// the handshake produced. The pinned promise is that nothing re-decides for the
// rest of the connection, so a single sample cannot disprove a verdict that is
// applied later; the window re-samples instead. The bound must exceed whatever
// deferral a re-decision could hide behind - the review's deferred-flip mutation
// used 250ms, and this window is roughly 3x that.
//
// Accepted coverage boundary, spelled out so the window is not read as a
// stronger claim than it makes: it proves "no re-decision observed for 700ms,
// at the loop's 5ms sampling granularity" and nothing more. Two things fall
// outside it - a re-decision deferred past the window (no wall-clock window can
// cover "the rest of the connection"), and a transient flip shorter than the
// sampling interval, which can land and unwind between two consecutive
// samples. The once-per-connection invariant itself is a code-path property:
// Conn.fileAuditOK is decided exactly once in Connect from the single
// registered frame, and readLoop has no FrameRegistered case that could
// re-decide it. The tests exercise the observable side; the guarantee lives in
// those two facts, not in this window.
const decisionStabilityWindow = 700 * time.Millisecond

// assertDecisionStable re-samples the probe across decisionStabilityWindow and
// fails if it drifts from the handshake verdict. In the refused case it also
// re-issues BeginFile on every pass and requires the negotiation sentinel - a
// refused attempt touches no gate state, so looping on it is free. In the
// granted case it only re-samples: keeping the family open is the job of the
// surrounding assertions, not of this helper.
//
// Its coverage is the window at its sampling granularity, so a drift that
// starts and ends between two consecutive 5ms samples is not reported here;
// see decisionStabilityWindow for why the invariant itself is a code-path
// property rather than something this loop establishes.
func assertDecisionStable(t *testing.T, conn *Conn, gate *auditGate, want bool) {
	t.Helper()
	deadline := time.Now().Add(decisionStabilityWindow)
	for {
		if conn.SupportsFileAudit() != want {
			t.Fatalf("the probe moved to %v mid-connection, want it to stay %v for the whole connection",
				conn.SupportsFileAudit(), want)
		}
		if !want {
			if _, err := gate.BeginFile(context.Background(), "pull", "/srv/stability.bin"); !errors.Is(err, errFileAuditUnsupportedRelay) {
				t.Fatalf("BeginFile during the stability window = %v, want errFileAuditUnsupportedRelay all the way", err)
			}
		}
		if !time.Now().Before(deadline) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestFileFamilyRefusedWhenCapabilityMissingFromList pins the membership rule
// behind the decision (review D1-1): the probe asks whether file-audit is in
// the list. A relay that declares other capabilities only (pong), or an empty
// list, has not declared file auditing, and an "any capability means modern"
// shortcut would wrongly let the file family through. That shortcut is the
// mutation this case is the guard for.
func TestFileFamilyRefusedWhenCapabilityMissingFromList(t *testing.T) {
	for _, caps := range [][]string{{proto.CapabilityPong}, {}} {
		conn, rel, gate := capConn(t, relayDoubleOpts{
			caps: caps, sendCapsField: true, kindAcks: true,
		}, 200*time.Millisecond)
		if conn.SupportsFileAudit() {
			t.Fatalf("capabilities %v declared no file-audit, host must treat the relay as undeclared", caps)
		}
		if _, err := gate.BeginFile(context.Background(), "push", "/srv/undeclared.bin"); !errors.Is(err, errFileAuditUnsupportedRelay) {
			t.Errorf("BeginFile against capabilities %v = %v, want errFileAuditUnsupportedRelay", caps, err)
		}
		if _, err := gate.BeginFileCmd(context.Background(), "remove", "/srv/undeclared", ""); !errors.Is(err, errFileAuditUnsupportedRelay) {
			t.Errorf("BeginFileCmd against capabilities %v = %v, want errFileAuditUnsupportedRelay", caps, err)
		}
		// Sample only after a round-trip: the frame list is written by the
		// double's goroutine, so an acked barrier is what turns "no file frame
		// reached the relay" into a checked fact rather than a race.
		ackBarrier(t, rel, gate, 9102)
		for _, rec := range rel.auditFrames() {
			if rec.Kind == "file" {
				t.Errorf("a file audit frame reached a relay that never declared the capability (kind %q phase %q id %d)",
					rec.Kind, rec.Phase, rec.ID)
			}
		}
	}
}

// TestFileFamilyAllowedForAnyCapabilityOrder pins that the probe is a search and
// not a prefix test (review D1-2): a multi-capability list grants file auditing
// whichever position file-audit sits at. "Look only at the first entry" is the
// mutation this case is the guard for.
func TestFileFamilyAllowedForAnyCapabilityOrder(t *testing.T) {
	for _, caps := range [][]string{
		{proto.CapabilityPong, proto.CapabilityFileAudit},
		{proto.CapabilityFileAudit, proto.CapabilityPong},
	} {
		conn, rel, gate := capConn(t, relayDoubleOpts{
			caps: caps, sendCapsField: true, kindAcks: true,
		}, time.Second)
		if !conn.SupportsFileAudit() {
			t.Fatalf("capabilities %v include file-audit, the relay must be treated as capable", caps)
		}
		ctx := context.Background()
		id, err := gate.BeginFile(ctx, "push", "/srv/ordered.bin")
		if err != nil {
			t.Fatalf("BeginFile against capabilities %v: %v", caps, err)
		}
		if !waitForFileStart(t, rel, id, time.Second) {
			t.Fatalf("capabilities %v: no file start frame for id %d reached the relay", caps, id)
		}
		if !gate.FinishFile(ctx, id, "push", "/srv/ordered.bin", 4, "beef", "", "completed", "") {
			t.Fatalf("capabilities %v: FinishFile was not acknowledged", caps)
		}
	}
}

// TestFileAuditDecisionStableAcrossSecondRegisteredFrame is the behavioural
// half of the sentence in docs/known-limitations.md that the decision does not
// change inside one connection (review D1-3, renamed for scope under review
// X5): it covers a bounded window - within decisionStabilityWindow, at 5ms
// sampling - after a second registered frame that would move the verdict in
// either direction. "Re-decide on every registered" is the mutation this case
// guards against, both immediately and deferred behind the barrier; a flip
// deferred past the window is invisible here by construction, and the "once
// per connection" half of the promise is pinned structurally instead, by
// TestFileAuditProbeWriteSitesAreGuarded (nego_structure_test.go): exactly one
// write to fileAuditOK in connectOnce, and readLoop never revisiting
// registered.
func TestFileAuditDecisionStableAcrossSecondRegisteredFrame(t *testing.T) {
	t.Run("modern then undeclared", func(t *testing.T) {
		conn, rel, gate := capConn(t, relayDoubleOpts{
			caps: []string{proto.CapabilityFileAudit}, sendCapsField: true, kindAcks: true,
			sendSecond: true, secondCaps: []string{proto.CapabilityPong},
		}, time.Second)
		ctx := context.Background()
		// The barrier replaces a settle delay: its ack travels in the same stream
		// behind the queued second registered frame, so readLoop has already
		// visited that frame when the ack is delivered.
		ackBarrier(t, rel, gate, 9103)
		id, err := gate.BeginFile(ctx, "pull", "/srv/stays-open.bin")
		if err != nil {
			t.Fatalf("a second registered frame must not revoke the handshake decision: %v", err)
		}
		if !waitForFileStart(t, rel, id, time.Second) {
			t.Fatal("the permitted file start never reached the relay")
		}
		// Re-assert across a window instead of sampling once, so a re-decision
		// that a mutation defers behind a timer cannot land unseen.
		assertDecisionStable(t, conn, gate, true)
	})
	t.Run("undeclared then modern", func(t *testing.T) {
		conn, rel, gate := capConn(t, relayDoubleOpts{
			sendCapsField: false, kindAcks: true,
			sendSecond: true, secondCaps: []string{proto.CapabilityFileAudit},
		}, 200*time.Millisecond)
		ackBarrier(t, rel, gate, 9104)
		if _, err := gate.BeginFile(context.Background(), "pull", "/srv/stays-closed.bin"); !errors.Is(err, errFileAuditUnsupportedRelay) {
			t.Errorf("BeginFile = %v, want the refusal to stay for this connection", err)
		}
		assertDecisionStable(t, conn, gate, false)
		// Sample after the barrier and after the window: a mutation that grants
		// the family late has by then had every chance to put its frame on the
		// wire, so a clean list here is ordered, not lucky.
		for _, rec := range rel.auditFrames() {
			if rec.Kind == "file" {
				t.Errorf("a later registered frame must not unlock the file family mid-connection (phase %q id %d)",
					rec.Phase, rec.ID)
			}
		}
		if conn.SupportsFileAudit() {
			t.Fatal("the probe must stay ungranted for this connection")
		}
	})
}

// TestLegacyRefusalTouchesNoGateState pins the "no half record, no leak" claim
// for both gate entries (review D2): the refusal returns before the transfer
// slot is taken and before a file id is consumed, so neither counter moves.
func TestLegacyRefusalTouchesNoGateState(t *testing.T) {
	conn, _, gate := legacyConn(t)
	if conn.SupportsFileAudit() {
		t.Fatal("this case needs a relay that never declared the capability")
	}
	ctx := context.Background()
	seqBefore := gate.fileSeq.Load()
	slotsBefore := gate.openTransfers.Load()

	id, err := gate.BeginFile(ctx, "push", "/srv/state.bin")
	if !errors.Is(err, errFileAuditUnsupportedRelay) {
		t.Fatalf("BeginFile = %v, want errFileAuditUnsupportedRelay", err)
	}
	if id != 0 {
		t.Errorf("refused BeginFile returned id %d, want 0", id)
	}
	cmdID, err := gate.BeginFileCmd(ctx, "rename", "/srv/old", "/srv/new")
	if !errors.Is(err, errFileAuditUnsupportedRelay) {
		t.Fatalf("BeginFileCmd = %v, want errFileAuditUnsupportedRelay", err)
	}
	if cmdID != 0 {
		t.Errorf("refused BeginFileCmd returned id %d, want 0", cmdID)
	}
	if got := gate.fileSeq.Load(); got != seqBefore {
		t.Errorf("fileSeq moved from %d to %d, a refused file family must not consume ids", seqBefore, got)
	}
	if got := gate.openTransfers.Load(); got != slotsBefore {
		t.Errorf("openTransfers moved from %d to %d, a refused file family must not hold slots", slotsBefore, got)
	}
}

// TestLegacyRefusalPrecedesSlotAdmission pins the order inside both entries
// (review D2): the negotiation refusal is returned before the open-transfer
// admission, so a saturated session still learns the real reason (the relay
// never declared the capability) instead of a concurrency-limit error. Moving
// the probe after acquireTransferSlot is the mutation this case guards.
func TestLegacyRefusalPrecedesSlotAdmission(t *testing.T) {
	_, _, gate := legacyConn(t)
	gate.openTransfers.Store(MaxOpenFileTransfers)
	ctx := context.Background()
	if _, err := gate.BeginFile(ctx, "push", "/srv/saturated.bin"); !errors.Is(err, errFileAuditUnsupportedRelay) {
		t.Errorf("BeginFile with the slot pool full = %v, want the not-declared refusal, not a concurrency error", err)
	}
	if _, err := gate.BeginFileCmd(ctx, "remove", "/srv/saturated", ""); !errors.Is(err, errFileAuditUnsupportedRelay) {
		t.Errorf("BeginFileCmd with the slot pool full = %v, want the not-declared refusal", err)
	}
	if got := gate.openTransfers.Load(); got != MaxOpenFileTransfers {
		t.Errorf("openTransfers = %d, want the refusal to leave the saturated count untouched", got)
	}
}

// TestLegacyFileAuditOptInFlagControlsTheFileFamily is the X1 escape hatch: the
// default refusal stays (protecting against pre-kind-routing relays), while an
// operator who cannot upgrade the relay now can opt this session in with
// --allow-legacy-file-audit and get working push/pull again. The double here is
// the shape that opt-in exists for: it routes file frames and acks them by
// kind, but never advertised the capability (baseline main is exactly this
// relay). The opt-in must not rewrite what the handshake observed:
// SupportsFileAudit stays false so the refusal copy and the note keep telling
// the truth about the declaration.
func TestLegacyFileAuditOptInFlagControlsTheFileFamily(t *testing.T) {
	// The relay double: modern audit path, no capabilities field at all.
	opts := relayDoubleOpts{sendCapsField: false, kindAcks: true}
	t.Run("flag off keeps the refusal", func(t *testing.T) {
		conn, _, gate := capConnFlag(t, opts, 200*time.Millisecond, false)
		if conn.SupportsFileAudit() {
			t.Fatal("this case needs a relay that never declared the capability")
		}
		if _, err := gate.BeginFile(context.Background(), "push", "/srv/off.bin"); !errors.Is(err, errFileAuditUnsupportedRelay) {
			t.Fatalf("BeginFile with the flag off = %v, want the negotiation refusal", err)
		}
	})
	t.Run("flag on admits the file family end to end", func(t *testing.T) {
		conn, rel, gate := capConnFlag(t, opts, time.Second, true)
		if conn.SupportsFileAudit() {
			t.Fatal("the opt-in must not pretend the relay declared the capability")
		}
		id, err := gate.BeginFile(context.Background(), "push", "/srv/on.bin")
		if err != nil {
			t.Fatalf("BeginFile with the flag on = %v, want the file family admitted", err)
		}
		if !waitForFileStart(t, rel, id, time.Second) {
			t.Fatalf("no file start frame for id %d reached the relay: the opt-in must run the real file audit path", id)
		}
		if !gate.FinishFile(context.Background(), id, "push", "/srv/on.bin", 4, "abcd", "", "completed", "") {
			t.Fatal("FinishFile was not acknowledged on the opted-in session")
		}
		if got := gate.openTransfers.Load(); got != 0 {
			t.Errorf("openTransfers = %d after the completed transfer, want 0", got)
		}
		if _, err := gate.BeginFileCmd(context.Background(), "remove", "/srv/on-gone", ""); err != nil {
			t.Errorf("BeginFileCmd on the opted-in session = %v, want the file family admitted", err)
		}
	})
}

// TestLegacyRefusalCopyNamesUndeclaredCapability pins the operator-facing text
// (review B1) and its recovery step (review C-3). The probe only proves the relay did not declare the capability;
// a relay can route kind:"file" frames correctly and simply not advertise it
// (baseline 82b15dd does exactly that). So the copy must not assert the server
// is old or that it lacks file auditing - that sends the operator the wrong way.
func TestLegacyRefusalCopyNamesUndeclaredCapability(t *testing.T) {
	_, _, gate := legacyConn(t)
	_, err := gate.BeginFile(context.Background(), "push", "/srv/copy.bin")
	if err == nil {
		t.Fatal("BeginFile against an undeclared relay must be refused")
	}
	text := err.Error()
	if !strings.Contains(text, "未声明") {
		t.Errorf("refusal text %q must say the capability was not declared", text)
	}
	if !strings.Contains(text, "命令操作不受影响") {
		t.Errorf("refusal text %q must keep the scope note that commands are unaffected", text)
	}
	// The recovery step is the operator's only way out: the host never
	// reconnects by itself (cmd/host/main.go runs one hostConnect then Serve;
	// client.go retries only the initial connect), so the copy has to name
	// both upgrading the server and restarting the host. "重新连接" would
	// promise an action the software does not take on its own (review X10);
	// without the accurate step the docs' recovery instruction has nothing on
	// the operator's screen to match it.
	if !strings.Contains(text, "升级服务端") {
		t.Errorf("refusal text %q must tell the operator to upgrade the server", text)
	}
	if !strings.Contains(text, "重新启动") {
		t.Errorf("refusal text %q must name restarting the host as the recovery step, which the host does not do on its own", text)
	}
	if strings.Contains(text, "重新连接") {
		t.Errorf("refusal text %q promises reconnecting, which no host code path performs after registration", text)
	}
	for _, assertion := range []string{"版本过旧", "不支持"} {
		if strings.Contains(text, assertion) {
			t.Errorf("refusal text %q asserts server capability %q; the handshake only proves it was not declared", text, assertion)
		}
	}
	if n := len([]rune(text)); n > 60 {
		t.Errorf("refusal text is %d runes, other host copy stays under 60", n)
	}
}

// isWideRune reports whether r occupies two terminal columns under the East
// Asian Width property (Unicode EastAsianWidth classes W and F, restricted to
// the CJK / fullwidth ranges this product's copy can contain - no emoji, which
// AGENTS.md keeps out of user-facing text). ConsoleUI.ShowStatus prints its
// argument verbatim (internal/host/ui.go has no width handling), so the column
// sum - not the rune count - decides whether a line wraps in an 80-column
// window: a run of CJK punctuation is one rune per two columns.
func isWideRune(r rune) bool {
	switch {
	case r >= 0x1100 && r <= 0x115F,
		r >= 0x2E80 && r <= 0x303E,
		r >= 0x3041 && r <= 0x33FF,
		r >= 0x3400 && r <= 0x4DBF,
		r >= 0x4E00 && r <= 0x9FFF,
		r >= 0xA000 && r <= 0xA4CF,
		r >= 0xA960 && r <= 0xA97F,
		r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xF900 && r <= 0xFAFF,
		r >= 0xFE10 && r <= 0xFE19,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60,
		r >= 0xFFE0 && r <= 0xFFE6,
		r >= 0x20000 && r <= 0x3FFFD:
		return true
	}
	return false
}

// terminalColumns returns the number of terminal columns s occupies.
func terminalColumns(s string) int {
	n := 0
	for _, r := range s {
		if isWideRune(r) {
			n += 2
			continue
		}
		n++
	}
	return n
}

// noteWrapGuardColumns is the terminal-column bound the handshake-note wrap
// guard enforces: a note line wider than this fails
// TestHandshakeNotesUndeclaredFileAudit through noteLineFitsWrapGuard.
// TestTerminalColumnsRuler pins both the value and the accept/reject boundary
// below it, so raising the bound to 79 or 80 cannot pass without also moving
// that assertion (review R4-X3, review F5-4).
const noteWrapGuardColumns = 78

// noteLineFitsWrapGuard reports whether a handshake note line stays unwrapped
// in an 80-column window under the bound above.
func noteLineFitsWrapGuard(line string) bool {
	return terminalColumns(line) <= noteWrapGuardColumns
}

// TestTerminalColumnsRuler guards the width ruler itself (review R4-X3): the
// anti-wrap assertion below trusts terminalColumns, and a ruler whose range
// table degenerates computes an 80-column CJK line as 59 columns - the
// assertion would then pass while telling a false story. So the ruler is
// pinned on its own, independently of the note texts. The same test also
// pins the wrap bound itself (review F5-4): before that, widening
// noteWrapGuardColumns from 78 to 79 or 80 left every assertion green, which
// made the guard toothless.
func TestTerminalColumnsRuler(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"", 0},                           // empty string occupies nothing
		{"abc", 3},                        // ASCII: one column per rune
		{"--allow-legacy-file-audit", 25}, // the flag name, all ASCII
		{"拒绝", 4},                         // CJK ideographs: two columns each
		{"：（）", 6},                        // fullwidth punctuation: two each
		{"a拒：b", 6},                       // mixed: 1 + 2 + 2 + 1
	} {
		if got := terminalColumns(tc.in); got != tc.want {
			t.Errorf("terminalColumns(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
	// The four handshake note lines are pinned to the rune/column readings
	// registered in docs/i18n.md (the HostFileAuditHandshakeNote entry) and
	// in the PR #55 body ledger, so copy that changes width cannot leave
	// those numbers stale.
	pinned := []struct{ runes, cols int }{
		{34, 57}, // refused: state line
		{47, 63}, // refused: recovery line
		{53, 68}, // opted-in: state line
		{29, 52}, // opted-in: risk line
	}
	lines := append(msg.HostFileAuditHandshakeNote(false), msg.HostFileAuditHandshakeNote(true)...)
	if len(lines) != len(pinned) {
		t.Fatalf("handshake note lines = %d, want %d", len(lines), len(pinned))
	}
	for i, line := range lines {
		if n, w := len([]rune(line)), terminalColumns(line); n != pinned[i].runes || w != pinned[i].cols {
			t.Errorf("note line %d = %d runes / %d columns (%q), want %d / %d (the registered reading)",
				i+1, n, w, line, pinned[i].runes, pinned[i].cols)
		}
	}
	// The wrap bound is pinned too (review F5-4): the guard has to reject
	// what the bound says it rejects, and changing the bound alone must
	// turn this red rather than silently widening the accepted copy.
	if noteWrapGuardColumns != 78 {
		t.Errorf("noteWrapGuardColumns = %d, want 78 (the registered wrap bound)", noteWrapGuardColumns)
	}
	for _, tc := range []struct {
		cols int
		fits bool
	}{
		{78, true},  // the bound itself still fits
		{79, false}, // one over the bound: rejected, even though most terminals would not wrap it yet
		{80, false}, // the window width: no margin left, any further cell forces a wrap
	} {
		line := strings.Repeat("a", tc.cols)
		if got := terminalColumns(line); got != tc.cols {
			t.Errorf("terminalColumns(%d-column ASCII line) = %d, want %d", tc.cols, got, tc.cols)
		}
		if got := noteLineFitsWrapGuard(line); got != tc.fits {
			t.Errorf("noteLineFitsWrapGuard(%d-column line) = %v, want %v", tc.cols, got, tc.fits)
		}
	}
}

// TestHandshakeNotesUndeclaredFileAudit pins the X2 visibility fix: when the
// relay's registered frame does not declare the capability, the host window
// gets exactly one fixed two-line note (state line, then recovery or risk
// line) at the moment the negotiation is decided - stating whether the session
// refuses (default) or runs opted-in via --allow-legacy-file-audit - and that
// note never carries the pairing code. A declared relay prints no such note.
func TestHandshakeNotesUndeclaredFileAudit(t *testing.T) {
	type run struct {
		name        string
		opts        relayDoubleOpts
		allowLegacy bool
		wantNotes   int
		wantWord    string // substring one of the note lines must name, if any
	}
	undeclared := relayDoubleOpts{sendCapsField: false, kindAcks: true}
	declared := relayDoubleOpts{caps: []string{proto.CapabilityFileAudit}, sendCapsField: true, kindAcks: true}
	// Review Y11: each note is two fixed lines (state, then recovery/risk).
	// Review Y22: the 60-rune bound is only the copy-length budget - CJK copy
	// takes two columns per rune, so the anti-wrap guard for the one place the
	// negotiation state is shown is the column sum below
	// (noteWrapGuardColumns), asserted alongside the rune budget.
	for _, tc := range []run{
		{"refused session notes the refusal", undeclared, false, 2, "已被拒绝"},
		{"opted-in session names the flag", undeclared, true, 2, "--allow-legacy-file-audit"},
		{"declared session stays silent", declared, false, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, srv := startCapRelay(t, tc.opts)
			ui := &fakeUI{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn, err := Connect(ctx, Config{
				ServerURL: srv.URL, WakeBudget: 5 * time.Second,
				UI: ui, AllowLegacyFileAudit: tc.allowLegacy,
			})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer conn.Close()
			_, statuses := ui.snapshot()
			if len(statuses) != tc.wantNotes {
				t.Fatalf("handshake note lines = %d (%v), want %d", len(statuses), statuses, tc.wantNotes)
			}
			if tc.wantNotes > 0 {
				joined := strings.Join(statuses, "\n")
				if !strings.Contains(joined, tc.wantWord) {
					t.Errorf("note lines %q must name the applied path %q", statuses, tc.wantWord)
				}
				for _, line := range statuses {
					// The double's registered payload carries this code; the
					// note must not repeat it (nor any token).
					if strings.Contains(line, "ABC-1234") {
						t.Errorf("handshake note must not echo the pairing code: %q", line)
					}
					if n := len([]rune(line)); n > 60 {
						t.Errorf("handshake note line is %d runes (%q), want <= 60 as the copy-length budget", n, line)
					}
					// The wrap guard: ShowStatus prints the line verbatim
					// (internal/host/ui.go), so what matters is terminal
					// columns. The bound (noteWrapGuardColumns = 78) sits
					// one column below the widest line that always
					// survives - 79 - and two below the 80-column window,
					// so it is a deliberate margin rather than the widest
					// line that cannot wrap: a 79-column line also
					// survives a terminal that defers wrapping until the
					// next character is written.
					if w := terminalColumns(line); !noteLineFitsWrapGuard(line) {
						t.Errorf("handshake note line is %d columns wide (%q), want <= %d so an 80-column terminal window does not wrap it", w, line, noteWrapGuardColumns)
					}
				}
			}
		})
	}
}
