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

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

// Negotiation tests for the file-audit frame family (item 225 条目 6).
//
// A pre-file-audit relay ("old relay") routes every audit frame through the
// command pipeline: a kind:"file" start lands as a command record with empty
// text, and its ack carries no kind, so a file begin waits out the audit
// timeout and softly pauses the whole session. The new host must detect that
// the peer relay cannot handle file frames during the handshake and refuse
// file operations before sending anything, while commands keep working.
//
// These tests speak to the observable behavior (error text, wire frames,
// pause state) so the same assertions compile against both the old code (red,
// proving the failure mode) and the negotiated code (green).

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

func startLegacyRelay(t *testing.T) (*legacyRelay, *httptest.Server) {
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
		// Read the hello frame (payload not validated: the old relay never
		// looks at capabilities either).
		if _, err := fc.ReadFrame(ctx); err != nil {
			return
		}
		// Registered exactly like the pre-file-audit relay: no capabilities
		// field at all.
		reg, _ := json.Marshal(map[string]string{"code": "ABC-1234", "session_id": "legacy-session"})
		if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameRegistered, JSON: reg}); err != nil {
			return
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
			// Old ack: {id, phase}, never a kind.
			ack, _ := json.Marshal(map[string]any{"id": rec.ID, "phase": rec.Phase})
			if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAck, JSON: ack}); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return rel, srv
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
	// upgrade. (Red on the baseline: the begin waits the ack timeout and
	// reports 审计通道不可用 instead.)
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

	// 3. No kind:"file" frame may reach the relay at all: the old relay would
	// mis-record it as a command with empty text.
	for _, rec := range rel.auditFrames() {
		if rec.Kind == "file" {
			t.Errorf("a file audit frame reached the legacy relay: %+v", rec)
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
		t.Fatalf("file start frame not sent to the advertising relay: %+v", rel.auditFrames())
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

// TestNewHostHelloAdvertisesFileAudit pins requirement 1's host side: the new
// host declares the capability in its hello, mirroring the pong precedent, so
// the relay can read the host's declaration too (today no relay decision
// depends on it; a new relay must never refuse a host for lacking it).
func TestNewHostHelloAdvertisesFileAudit(t *testing.T) {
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
		if caps := helloCaps(); caps != nil {
			if !proto.HasCapability(caps, proto.CapabilityFileAudit) {
				t.Fatalf("host hello capabilities = %v, want it to include %q", caps, proto.CapabilityFileAudit)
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
func startHelloCapturingRelay(t *testing.T) (func() []string, *httptest.Server) {
	t.Helper()
	var mu sync.Mutex
	var caps []string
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
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return caps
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

// advertisingRelay is a relay double whose registered frame echoes
// proto.CapabilityFileAudit and whose acks carry the kind, matching a
// post-file-audit relay. It acks file and command records into their own
// (kind, id) space.
func startAdvertisingRelay(t *testing.T) (*legacyRelay, *httptest.Server) {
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
		if _, err := fc.ReadFrame(ctx); err != nil {
			return
		}
		reg, _ := json.Marshal(map[string]any{
			"code": "ABC-1234", "session_id": "modern-session",
			"capabilities": []string{proto.CapabilityFileAudit},
		})
		if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameRegistered, JSON: reg}); err != nil {
			return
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
			// Modern ack: carries the kind so the host matches it to the
			// right (kind, id) waiter.
			kind := rec.Kind
			if kind == "" {
				kind = "command"
			}
			ack, _ := json.Marshal(map[string]any{"kind": kind, "id": rec.ID, "phase": rec.Phase})
			if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAck, JSON: ack}); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return rel, srv
}

// TestOldHostToleratesNewRegisteredField proves the compatibility claim for
// requirement 3c: the added capabilities field is harmless to an OLD host that
// predates it. The old host decoded registered into a Code/SessionID-only
// struct with encoding/json's default (no DisallowUnknownFields anywhere in
// the repo), so an unknown field is ignored and Code/SessionID still parse.
func TestOldHostToleratesNewRegisteredField(t *testing.T) {
	// oldRegisteredPayload is verbatim the pre-feature struct shape
	// (git 272db58/bca08d3/82b15dd: only Code and SessionID).
	type oldRegisteredPayload struct {
		Code      string `json:"code"`
		SessionID string `json:"session_id"`
	}
	// The new relay's wire payload, with the extra capabilities field.
	raw, err := json.Marshal(map[string]any{
		"code": "ABC-1234", "session_id": "modern-session",
		"capabilities": []string{proto.CapabilityFileAudit},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var old oldRegisteredPayload
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatalf("old host decode of the new registered payload failed: %v", err)
	}
	if old.Code != "ABC-1234" || old.SessionID != "modern-session" {
		t.Fatalf("old host lost fields: %+v", old)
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
// host-code case: a host whose hello does NOT declare the new capability
// (the released old shape) still completes a full file audit against the real
// relay, because the gate decision comes from the relay's registered echo,
// never from the host's own declaration, and the relay never gates on it.
// Removing the host-side probe turns this red (fault-injection run recorded
// in the PR/worker report).
func TestLegacyHelloHostCompletesFileAuditWithRealRelay(t *testing.T) {
	orig := hostHelloCapabilities
	hostHelloCapabilities = []string{proto.CapabilityPong}
	t.Cleanup(func() { hostHelloCapabilities = orig })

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
	conn, err := Connect(ctx, Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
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
