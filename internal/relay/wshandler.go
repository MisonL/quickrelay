package relay

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/clientip"
	"github.com/MisonL/quickrelay/internal/proto"
)

// AuditWriter receives two-phase audit reports from hosts. Start
// must return nil only after the record is durable; the relay then acks the
// host. A start that cannot be persisted produces a cmd-error control frame.
// Command and file transfer records share the protocol but keep separate
// (kind, id) identity spaces.
type AuditWriter interface {
	RecordCommandStart(sessionID string, payload json.RawMessage) error
	RecordCommandResult(sessionID string, payload json.RawMessage) error
	RecordCommandUnknown(sessionID string, commandID uint64) error
	RecordFileStart(sessionID string, payload json.RawMessage) error
	RecordFileResult(sessionID string, payload json.RawMessage) error
	RecordFileUnknown(sessionID string, fileID uint64) error
}

// HandlerConfig tunes handshake timeouts, audit delivery and auth failure
// limits. Zero values select the documented defaults.
type HandlerConfig struct {
	// Audit is the durable audit sink. Production always injects one
	// (cmd/server wires the console AuditLog); a handler without one refuses
	// every audit frame (cmd-error audit-unavailable) instead of
	// acknowledging a record that was never persisted, so an unaudited
	// command or file operation cannot run.
	Audit             AuditSink
	Now               func() time.Time
	HandshakeTimeout  time.Duration
	MaxAuthFailures   int
	AuthFailureWindow time.Duration
	// TrustedProxyHeader enables per-source limits keyed by this header
	// (for example "X-Forwarded-For"). Empty ignores forwarded headers.
	TrustedProxyHeader string
	// MaxInflightHandshakes caps upgrades that have not completed their
	// first frame. MaxHandshakesPerSource caps the same per source. Both are
	// counted per endpoint (/ws/host and /ws/agent each have their own
	// budget), so saturating one endpoint never refuses the other.
	MaxInflightHandshakes  int
	MaxHandshakesPerSource int
	// HeartbeatInterval is how often each live peer is pinged and
	// HeartbeatTimeout bounds the ping write and the wait for a pong for
	// peers that declared proto.CapabilityPong (legacy peers only need the
	// write to succeed). Zero values select the documented defaults (30s and
	// 10s). Ping, pong and 32 KiB stream frames share one writer, so a very
	// slow link (roughly below 3-5 KB/s or badly congested) can need a
	// larger timeout to avoid closing a live session.
	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration
}

// AuditSink is kept as an alias for the earlier name.
type AuditSink = AuditWriter

// NewHandler builds the matchmaking routes around one audit writer.
func NewHandler(st *Store, audit AuditWriter) *http.ServeMux {
	return NewHandlerConfig(st, HandlerConfig{Audit: audit})
}

// NewHandlerConfig is NewHandler with explicit handshake limits. It
// subscribes to session close notifications so a close tears down both
// WebSocket peers.
func NewHandlerConfig(st *Store, cfg HandlerConfig) *http.ServeMux {
	_, mux := newHandler(st, cfg)
	return mux
}

// NewHandlerConfigWithHandler is NewHandlerConfig that also returns the live
// Handler, so the server can call Shutdown and WaitHandlers to drain in-flight
// WebSocket handlers before shared resources such as the audit file close.
func NewHandlerConfigWithHandler(st *Store, cfg HandlerConfig) (*http.ServeMux, *Handler) {
	h, mux := newHandler(st, cfg)
	return mux, h
}

func newHandler(st *Store, cfg HandlerConfig) (*Handler, *http.ServeMux) {
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.MaxAuthFailures <= 0 {
		cfg.MaxAuthFailures = DefaultAuthBurst
	}
	if cfg.AuthFailureWindow <= 0 {
		cfg.AuthFailureWindow = DefaultAuthRefill
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxInflightHandshakes <= 0 {
		cfg.MaxInflightHandshakes = DefaultMaxInflightHandshakes
	}
	if cfg.MaxHandshakesPerSource <= 0 {
		cfg.MaxHandshakesPerSource = DefaultMaxHandshakesPerSource
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = DefaultHeartbeatTimeout
	}
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	h := &Handler{
		st:             st,
		cfg:            cfg,
		auditGates:     make(map[string]*auditGate),
		peers:          make(map[string]*sessionPeers),
		pending:        make(map[string]map[pendingKey]struct{}),
		failures:       make(map[string][]time.Time),
		logger:         log.Default(),
		workers:        newActiveTracker(),
		shutdownCtx:    shutdownCtx,
		shutdownCancel: shutdownCancel,
	}
	for i := range h.handshakes {
		h.handshakes[i].perSource = make(map[string]int)
	}
	h.lastFailurePrune = cfg.Now()
	st.SubscribeClose(h.teardown)
	st.AddJanitor(h.pruneFailures)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/host", h.handleHost)
	mux.HandleFunc("GET /ws/agent", h.handleAgent)
	return h, mux
}

// Handler owns the live peer maps for the matchmaking routes.
type Handler struct {
	st  *Store
	cfg HandlerConfig

	mu sync.Mutex
	// auditGates holds one lock per session, guarded by mu and reference
	// counted by its waiters. Each session's durable audit writes and pending
	// tracking run under its own gate against finishSession taking that
	// session's snapshot, so a start record that is being persisted when the
	// session closes cannot be missed by the unknown sweep. The gate is
	// per session on purpose: a durable write costs an fsync, so a global
	// lock would let one slow disk stall every other session's audit path.
	// Network acks are sent outside it.
	auditGates map[string]*auditGate
	peers      map[string]*sessionPeers
	pending    map[string]map[pendingKey]struct{}
	failures   map[string][]time.Time
	// handshakes holds one in-flight budget per handshakeKind, indexed by the
	// kind constant. Host and agent count into separate budgets so a flood of
	// half-open upgrades on one endpoint never refuses the other.
	handshakes       [2]handshakeBudget
	lastFailurePrune time.Time
	logger           *log.Logger
	// workers tracks live WebSocket handler goroutines and bridge copies so
	// shutdown can wait for every in-flight audit writer before the audit
	// file closes.
	workers *activeTracker
	// shutdownCtx is canceled by Shutdown to abort handshakes still waiting
	// for their first frame. Established sessions are closed by the store, so
	// they do not depend on it.
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
}

// Shutdown aborts WebSocket handshakes that are still waiting for their first
// frame. Established sessions are unaffected; the store closes those. The
// server calls it during shutdown so pre-session connections cannot hold
// handler goroutines until the handshake timeout.
func (h *Handler) Shutdown() {
	h.shutdownCancel()
}

// WaitHandlers blocks until every WebSocket handler goroutine and bridge copy
// has returned, or ctx ends. It reports whether the drain completed.
func (h *Handler) WaitHandlers(ctx context.Context) bool {
	return h.workers.wait(ctx)
}

// ActiveHandlers reports the number of live WebSocket handler goroutines and
// bridge copies; shutdown logs it when the drain times out.
func (h *Handler) ActiveHandlers() int {
	return h.workers.count()
}

// activeTracker counts live WebSocket handler goroutines and bridge copies so
// shutdown can wait for them. wait observes a channel closed while the count
// is zero, so it respects a context deadline without a polling loop.
type activeTracker struct {
	mu     sync.Mutex
	active int
	idle   chan struct{}
}

func newActiveTracker() *activeTracker {
	t := &activeTracker{idle: make(chan struct{})}
	close(t.idle)
	return t
}

func (t *activeTracker) add() {
	t.mu.Lock()
	if t.active == 0 {
		t.idle = make(chan struct{})
	}
	t.active++
	t.mu.Unlock()
}

func (t *activeTracker) done() {
	t.mu.Lock()
	t.active--
	if t.active == 0 {
		close(t.idle)
	}
	t.mu.Unlock()
}

func (t *activeTracker) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active
}

func (t *activeTracker) wait(ctx context.Context) bool {
	t.mu.Lock()
	idle := t.idle
	t.mu.Unlock()
	select {
	case <-idle:
		return true
	case <-ctx.Done():
		return false
	}
}

// sessionPeers holds the live connections of one session. Entries survive a
// peer's own disconnect so teardown can still close the other side; teardown
// is the only close point, and an entry that both sides left (dropPeer) is
// removed once it holds no connection.
type sessionPeers struct {
	host     *peer
	agent    *peer
	hostGone bool
}

// peerRole tells which side of the session a peer is, so a broken copy can
// report the side that actually dropped.
type peerRole uint8

const (
	peerHost peerRole = iota
	peerAgent
)

// peer is one live WebSocket connection (host or agent). Its Dispatch is the
// only reader; control frames come from Control() and SSH bytes from
// Stream().
type peer struct {
	id        string
	role      peerRole
	fc        proto.FrameConn
	dispatch  *proto.Dispatch
	closeOnce sync.Once
	// pong carries the answer to the latest heartbeat ping. The handler loop
	// calls notePong when a FramePong arrives; the channel is buffered so a
	// late pong from an earlier round can never block the reader.
	pong chan struct{}
	// requiresPong is set when the peer's hello declared proto.CapabilityPong.
	// Peers that predate the capability keep the old write-success liveness
	// rule, so a new relay does not drop their sessions after one heartbeat.
	requiresPong bool
	// advertisesFileAudit mirrors requiresPong for the other capability that
	// has a one-sided verdict: it records whether the registered frame this
	// session was handed to the writer carried proto.CapabilityFileAudit (the
	// same slice the frame was marshalled from - review Y6 - so it describes
	// the frame, not a two-sided agreement the host's later behaviour alone
	// can show). It exists so the outcome is a named, observable piece of
	// session state rather than only a side effect of building the payload.
	advertisesFileAudit bool
	// heartbeatFailed marks a peer the heartbeat loop is closing after a
	// failed ping write or a missing pong, so the session records
	// heartbeat-timeout instead of host-lost/agent-lost.
	heartbeatFailed atomic.Bool
	// sendingPing is true while a heartbeat ping write is in flight. If the
	// connection dies during that write, peerCloseReason still attributes the
	// close to the heartbeat instead of the generic write-failed fallback.
	sendingPing atomic.Bool
}

func newPeer(id string, role peerRole, fc proto.FrameConn, dispatch *proto.Dispatch) *peer {
	return &peer{id: id, role: role, fc: fc, dispatch: dispatch, pong: make(chan struct{}, 1)}
}

// notePong records one heartbeat reply for the waiting pingPeer call.
func (p *peer) notePong() {
	if p.pong == nil {
		return
	}
	select {
	case p.pong <- struct{}{}:
	default:
	}
}

func (p *peer) stream() net.Conn { return p.dispatch.Stream() }

// close tells the peer why the session ended and then shuts the stream down.
// The first reason wins; later calls are no-ops so a peer that dropped on its
// own never overwrites the reason recorded for the session.
func (p *peer) close(reason string) {
	p.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		raw, _ := json.Marshal(closeInfo{Reason: reason})
		_ = p.dispatch.SendControlSync(ctx, proto.Frame{Type: proto.FrameClose, JSON: raw})
		cancel()
		_ = p.dispatch.Close()
	})
}

type hostHello struct {
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Version      string   `json:"version"`
	HostPubkey   string   `json:"host_pubkey"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// Display strings from hello are bounded before they reach the store or the
// console: a hostile host could otherwise fill every pending row and the
// audit page with 64 KiB of text.
const (
	maxHostnameLen = 128
	maxHelloField  = 64
)

// SanitizeDisplayText cleans the host-reported display strings from hello
// (hostname, os, arch, version) before they reach the store or any rendering,
// so the console approval list, the audit page and the audit JSONL all show
// the same value and no host can disguise what it is with control characters
// or Unicode format (Cf) characters such as bidi overrides. Control and format
// characters are dropped; whitespace and line/paragraph separators collapse to
// a single ASCII space; ordinary visible characters (ASCII, CJK, punctuation)
// pass through unchanged. The console applies the same function again when
// rendering the platform column, so a value stored before this cleanup cannot
// reach the page either.
func SanitizeDisplayText(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	space := false
	for _, r := range name {
		switch {
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		case unicode.IsSpace(r), r == '\u2028', r == '\u2029':
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// Audit failure reasons travel from the host into the audit file and the
// console page. The host folds and truncates them before sending
// (internal/host/audit_reason.go), but the relay cannot take a well-behaved
// host for granted: a modified or buggy host could send a reason carrying
// bidi overrides or filling the record. The relay applies the same bound at
// the frame boundary, before the record reaches the audit sink, and the
// console applies it again when writing a record, so neither side depends on
// the other having done it.
const (
	maxAuditReasonBytes      = 200
	auditReasonTruncatedMark = "…（已截断）"
)

// SanitizeAuditReason folds a host-reported failure reason into one safe
// line and caps it at maxAuditReasonBytes with the same rule the host applies
// before sending (internal/host/audit_reason.go): runs of whitespace, control
// characters and Unicode format (Cf) characters such as bidi overrides fold
// into one ASCII space, both ends are trimmed, and an over-long text is cut
// on a rune boundary with the truncation marker inside the budget. A clean
// host-sent reason is unchanged, so applying the rule at the relay and again
// in the console is idempotent.
func SanitizeAuditReason(reason string) string {
	return truncateAuditReason(foldAuditReason(reason))
}

// foldAuditReason keeps the host's foldAuditReason basis: every run of
// spaces and control or format characters becomes one space, and leading or
// trailing runs are dropped. Text holding nothing else folds to an empty
// string.
func foldAuditReason(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	space := false
	for _, r := range text {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// truncateAuditReason mirrors the host's budget: the marker and the space in
// front of it count against maxAuditReasonBytes, and a multi-byte rune is
// never split.
func truncateAuditReason(text string) string {
	if len(text) <= maxAuditReasonBytes {
		return text
	}
	budget := maxAuditReasonBytes - len(auditReasonTruncatedMark) - 1
	if budget < 0 {
		budget = 0
	}
	cut := strings.TrimRight(truncateAuditRunes(text, budget), " ")
	if cut == "" {
		return auditReasonTruncatedMark
	}
	return cut + " " + auditReasonTruncatedMark
}

// truncateAuditRunes cuts s to at most max bytes without splitting a UTF-8
// rune.
func truncateAuditRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := 0
	for i := range s {
		if i > max {
			break
		}
		cut = i
	}
	return s[:cut]
}

// sanitizeAuditFrameReason rewrites the reason field of one raw audit frame
// when it differs from its sanitized form. The whole frame is kept: only the
// reason value is replaced, so fields the relay does not model still reach
// the audit sink unchanged. The frame is forwarded as-is when the reason is
// already clean (the common case for a compliant host).
func sanitizeAuditFrameReason(raw json.RawMessage, reason string) json.RawMessage {
	clean := SanitizeAuditReason(reason)
	if clean == reason {
		return raw
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return raw
	}
	encoded, err := json.Marshal(clean)
	if err != nil {
		return raw
	}
	fields["reason"] = encoded
	out, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return out
}

func hostHelloProblem(h hostHello) string {
	switch {
	case h.HostPubkey == "":
		return "protocol-error: host_pubkey missing"
	case len(h.Hostname) > maxHostnameLen:
		return "protocol-error: hostname too long"
	case len(h.OS) > maxHelloField:
		return "protocol-error: os too long"
	case len(h.Arch) > maxHelloField:
		return "protocol-error: arch too long"
	case len(h.Version) > maxHelloField:
		return "protocol-error: version too long"
	default:
		return ""
	}
}

type agentHello struct {
	Token        string   `json:"token"`
	Pubkey       string   `json:"pubkey"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type registeredPayload struct {
	Code      string `json:"code"`
	SessionID string `json:"session_id"`
	// Capabilities is this relay's own advertisement, sent in the frame that
	// completes a host's registration. It is the host's probe for the audit
	// frame families this build really handles; a host that sees no
	// proto.CapabilityFileAudit here refuses the file family before sending,
	// instead of handing a relay an audit frame it would mis-record.
	Capabilities []string `json:"capabilities,omitempty"`
}

// registeredCapabilities returns the capability list every registered frame
// carries to a host. The scope is the registered frame only - it does not
// enumerate what relay speaks in the other direction: pong needs no echo
// here because the heartbeat reads the peer's hello declaration, so the
// absence of proto.CapabilityPong from this list is deliberate (the old name
// relayHostCapabilities invited exactly that confusion, review X10). It
// describes what THIS relay does on the audit path: kind-routed
// file records and kind-bearing acks. Keep it in step with the handler: a
// capability may only be listed here once handleAuditFrame really routes and
// acks by kind. A function returning a fresh slice, not a package variable
// (review X9): no code path may mutate the advertisement between sessions.
func registeredCapabilities() []string { return []string{proto.CapabilityFileAudit} }

type readyPayload struct {
	SessionID  string `json:"session_id"`
	HostPubkey string `json:"host_pubkey"`
	Deadline   string `json:"deadline"`
}

type pubkeyPayload struct {
	Pubkey   string `json:"pubkey"`
	Deadline string `json:"deadline,omitempty"`
}

type ackPayload struct {
	Kind  string `json:"kind,omitempty"`
	ID    uint64 `json:"id"`
	Phase string `json:"phase,omitempty"`
}

// auditKinds are the two record families carried by frame type FrameCmd.
const (
	auditKindCommand = "command"
	auditKindFile    = "file"
)

// auditPayload is one host audit report. Command frames carry text/exit;
// file frames carry dir/path/bytes/sha256/status/reason. A frame without a
// kind is a command for backward compatibility.
//
// The relay forwards the raw frame bytes untouched, so what reaches the
// audit file is decided by the console sink's parsing struct alone:
// target, for instance, persists without being named here. Keep this
// struct in step with the frame anyway, because handleAuditFrame decodes
// it to route and ack records (kind, phase, id, including the
// result-without-start check), and the test fakes decode payloads through
// it; a field missing here loses information on those paths, though it
// does not keep the field from reaching the audit file.
type auditPayload struct {
	Kind          string `json:"kind,omitempty"`
	Phase         string `json:"phase"`
	ID            uint64 `json:"id"`
	Dir           string `json:"dir,omitempty"`
	Path          string `json:"path,omitempty"`
	Text          string `json:"text,omitempty"`
	TextSHA256    string `json:"text_sha256,omitempty"`
	Exit          int    `json:"exit,omitempty"`
	Bytes         int64  `json:"bytes,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SHA256Skipped string `json:"sha256_skipped,omitempty"`
	Status        string `json:"status,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// pendingKey identifies an in-flight audit record within a session.
type pendingKey struct {
	kind string
	id   uint64
}

type closeInfo struct {
	Reason string `json:"reason"`
}

func defaultUpgrader(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	return websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
}

func (h *Handler) handleHost(w http.ResponseWriter, r *http.Request) {
	h.workers.add()
	defer h.workers.done()
	ip := clientip.ClientIP(r, h.cfg.TrustedProxyHeader)
	if !h.acquireHandshake(handshakeHost, ip) {
		http.Error(w, "too many pending handshakes", http.StatusTooManyRequests)
		return
	}
	release := h.handshakeReleaser(handshakeHost, ip)
	defer release()

	ws, err := defaultUpgrader(w, r)
	if err != nil {
		return
	}
	fc := proto.NewFrameConn(ws)
	runCtx, cancel := context.WithCancel(context.Background())
	dispatch := proto.NewDispatch(fc)
	p := newPeer("", peerHost, fc, dispatch)
	defer cancel()
	// Every exit path closes the peer. Until the session exists the generic
	// reason is the only one there is; afterwards closeOnExit uses the close
	// reason recorded for the session so the wire and the record agree.
	var sessionID string
	defer func() { h.closeOnExit(sessionID, "host-closed", p) }()

	hsCtx, cancelHS := context.WithTimeout(runCtx, h.cfg.HandshakeTimeout)
	// Shutdown aborts a connection that never sent its first frame; the
	// established session path below is closed by the store instead.
	stopShutdown := context.AfterFunc(h.shutdownCtx, cancelHS)
	f, err := dispatch.ReadControl(hsCtx)
	stopShutdown()
	cancelHS()
	if err != nil {
		return
	}
	if f.Type != proto.FrameHello {
		p.close("protocol-error")
		return
	}
	var hello hostHello
	if err := json.Unmarshal(f.JSON, &hello); err != nil {
		p.close("protocol-error: malformed hello")
		return
	}
	if problem := hostHelloProblem(hello); problem != "" {
		p.close(problem)
		return
	}
	p.requiresPong = proto.HasCapability(hello.Capabilities, proto.CapabilityPong)
	sess, err := h.st.Register(HostInfo{
		Hostname:   SanitizeDisplayText(hello.Hostname),
		OS:         SanitizeDisplayText(hello.OS),
		Arch:       SanitizeDisplayText(hello.Arch),
		Version:    SanitizeDisplayText(hello.Version),
		HostPubkey: hello.HostPubkey,
		RemoteIP:   ip,
	})
	if err != nil {
		release()
		p.close(registerErrorReason(err))
		return
	}
	release()
	p.id = sess.ID
	sessionID = sess.ID
	if !h.addPeer(sess.ID, p) {
		return
	}
	defer h.dropPeer(sess.ID, p)
	if err := h.st.SetHostConnected(sess.ID, true); err != nil {
		h.finishSession(sess.ID)
		return
	}

	// One list, two users (review Y6): the advertisement is decided once here
	// and the SAME slice goes into the marshalled frame and into the logged
	// verdict, so the log can never report an advertisement the frame did not
	// carry. The line is written after the frame is handed to the writer, and
	// it states what the registered frame carried - not a settled two-sided
	// negotiation, which only the host's later behaviour can show.
	// Only capability names go to the log - the registered payload carries
	// the pairing code, and server-side logging keeps to the SHA-256
	// fingerprint for session identity.
	caps := registeredCapabilities()
	regRaw, _ := json.Marshal(registeredPayload{
		Code: sess.Code, SessionID: sess.ID, Capabilities: caps,
	})
	p.advertisesFileAudit = proto.HasCapability(caps, proto.CapabilityFileAudit)
	writeCtx, cancelWrite := context.WithTimeout(runCtx, 10*time.Second)
	err = dispatch.SendControl(writeCtx, proto.Frame{Type: proto.FrameRegistered, JSON: regRaw})
	cancelWrite()
	if err != nil {
		h.hostGoneWith(sess.ID, peerCloseReason(p, ""))
		return
	}
	h.logger.Printf("relay: session %s registered frame advertises file-audit=%t",
		Fingerprint(sess.ID), p.advertisesFileAudit)

	go heartbeat(runCtx, p, h.cfg.HeartbeatInterval, h.cfg.HeartbeatTimeout)

	for {
		f, err := dispatch.ReadControl(runCtx)
		if err != nil {
			h.hostGoneWith(sess.ID, peerCloseReason(p, ""))
			return
		}
		switch f.Type {
		case proto.FrameCmd:
			h.handleAuditFrame(sess.ID, p, runCtx, f.JSON)
		case proto.FramePong:
			p.notePong()
		case proto.FrameClose:
			h.hostGone(sess.ID)
			return
		}
	}
}

func (h *Handler) handleAgent(w http.ResponseWriter, r *http.Request) {
	h.workers.add()
	defer h.workers.done()
	ip := clientip.ClientIP(r, h.cfg.TrustedProxyHeader)
	if h.authFailureExceeded(ip) {
		http.Error(w, "too many failed authentications", http.StatusTooManyRequests)
		return
	}
	if !h.acquireHandshake(handshakeAgent, ip) {
		http.Error(w, "too many pending handshakes", http.StatusTooManyRequests)
		return
	}
	release := h.handshakeReleaser(handshakeAgent, ip)
	defer release()

	ws, err := defaultUpgrader(w, r)
	if err != nil {
		return
	}
	fc := proto.NewFrameConn(ws)
	runCtx, cancel := context.WithCancel(context.Background())
	dispatch := proto.NewDispatch(fc)
	p := newPeer("", peerAgent, fc, dispatch)
	defer cancel()
	// See handleHost: the generic reason is only for connections that never
	// reached a session; afterwards the session record decides.
	var sessionID string
	defer func() { h.closeOnExit(sessionID, "agent-closed", p) }()

	hsCtx, cancelHS := context.WithTimeout(runCtx, h.cfg.HandshakeTimeout)
	// Shutdown aborts a connection that never sent its first frame; the
	// established session path below is closed by the store instead.
	stopShutdown := context.AfterFunc(h.shutdownCtx, cancelHS)
	f, err := dispatch.ReadControl(hsCtx)
	stopShutdown()
	cancelHS()
	if err != nil {
		return
	}
	if f.Type != proto.FrameAgentHello {
		p.close("protocol-error")
		return
	}
	var hello agentHello
	if err := json.Unmarshal(f.JSON, &hello); err != nil || hello.Token == "" || hello.Pubkey == "" {
		h.recordAuthFailure(ip)
		p.close("auth-required")
		return
	}
	p.requiresPong = proto.HasCapability(hello.Capabilities, proto.CapabilityPong)
	sess, err := h.st.ConsumeToken(hello.Token, hello.Pubkey)
	if err != nil {
		release()
		h.recordAuthFailure(ip)
		p.close(tokenErrorReason(err))
		return
	}
	release()
	h.clearAuthFailures(ip)
	p.id = sess.ID
	sessionID = sess.ID
	if !h.addPeer(sess.ID, p) {
		return
	}
	defer h.dropPeer(sess.ID, p)

	readyRaw, _ := json.Marshal(readyPayload{
		SessionID:  sess.ID,
		HostPubkey: sess.HostPubkey,
		Deadline:   sess.Deadline.UTC().Format(time.RFC3339),
	})
	writeCtx, cancelWrite := context.WithTimeout(runCtx, 10*time.Second)
	err = dispatch.SendControl(writeCtx, proto.Frame{Type: proto.FrameReady, JSON: readyRaw})
	cancelWrite()
	if err != nil {
		h.agentGoneWith(sess.ID, peerCloseReason(p, ""))
		return
	}

	host := h.liveHost(sess.ID)
	pubRaw, _ := json.Marshal(pubkeyPayload{
		Pubkey:   hello.Pubkey,
		Deadline: sess.Deadline.UTC().Format(time.RFC3339),
	})
	if host != nil {
		if err := writePeer(runCtx, host, proto.Frame{Type: proto.FrameAgentPubkey, JSON: pubRaw}); err != nil {
			h.hostGoneWith(sess.ID, peerCloseReason(host, ""))
			return
		}
	}

	if host == nil {
		h.agentGone(sess.ID)
		return
	}
	h.workers.add()
	go func() {
		defer h.workers.done()
		h.bridge(sess.ID, host, p)
	}()

	go heartbeat(runCtx, p, h.cfg.HeartbeatInterval, h.cfg.HeartbeatTimeout)
	for {
		f, err := dispatch.ReadControl(runCtx)
		if err != nil {
			h.agentGoneWith(sess.ID, peerCloseReason(p, ""))
			return
		}
		switch f.Type {
		case proto.FramePong:
			p.notePong()
		case proto.FrameBye:
			// An orderly agent shutdown names the close reason; teardown still
			// removes both peers immediately.
			_ = h.st.Close(sess.ID, "agent-quit")
			return
		case proto.FrameClose:
			h.agentGone(sess.ID)
			return
		}
	}
}

// handleAuditFrame implements the relay side of the two-phase audit: a start
// record is written durably before the host receives its ack. Command frames
// and file transfer frames share the path but keep separate id spaces.
func (h *Handler) handleAuditFrame(sessionID string, p *peer, ctx context.Context, raw json.RawMessage) {
	var rec auditPayload
	if err := json.Unmarshal(raw, &rec); err != nil {
		return
	}
	kind := rec.Kind
	if kind == "" {
		kind = auditKindCommand
	}
	if kind != auditKindCommand && kind != auditKindFile {
		return
	}
	// The reason field is host-controlled text that lands in the audit file
	// and on the console page; bound and fold it here, before the record is
	// routed to the sink.
	raw = sanitizeAuditFrameReason(raw, rec.Reason)
	switch rec.Phase {
	case "start":
		closed, err := h.beginAuditRecord(sessionID, kind, rec.ID, raw)
		if err != nil {
			h.logger.Printf("relay: audit start failed for session %s kind %s: %v", Fingerprint(sessionID), kind, err)
			if errors.Is(err, errTooManyPendingRecords) {
				// The per-session pending cap refused this start only; name the
				// record so the host refuses this operation without treating it
				// as an audit outage (which would hard-pause the whole session).
				h.refuseAuditRecord(p, ctx, kind, rec.ID, "too-many-pending")
			} else {
				h.refuseAudit(p, ctx)
			}
			return
		}
		if closed {
			return
		}
		if err := h.ackAudit(p, ctx, kind, rec.ID, "start"); err != nil {
			h.logger.Printf("relay: audit start ack failed for session %s kind %s id %d: %v", Fingerprint(sessionID), kind, rec.ID, err)
		}
	case "result":
		if err := h.finishAuditRecord(sessionID, kind, rec.ID, raw); err != nil {
			if errors.Is(err, errResultWithoutStart) {
				// A modified host must not be able to write an outcome with no
				// command text or transfer path: the result is dropped and
				// named in the relay log instead of reaching the audit file.
				// The refusal names the record so the host settles this one
				// wait instead of treating it as an audit outage: during a
				// session's teardown window the close sweep has already
				// recorded the record as unknown, and the host is only
				// finishing up.
				h.logger.Printf("relay: rejected audit result without a start for session %s kind %s id %d", Fingerprint(sessionID), kind, rec.ID)
				h.refuseAuditRecord(p, ctx, kind, rec.ID, "result-without-start")
				return
			}
			h.logger.Printf("relay: audit result failed for session %s kind %s: %v", Fingerprint(sessionID), kind, err)
			h.refuseAudit(p, ctx)
			return
		}
		if err := h.ackAudit(p, ctx, kind, rec.ID, "result"); err != nil {
			h.logger.Printf("relay: audit result ack failed for session %s kind %s id %d: %v", Fingerprint(sessionID), kind, rec.ID, err)
		}
	}
}

type auditPhase int

const (
	auditStart auditPhase = iota
	auditResult
)

// errNoAuditSink reports an audit frame that reached a handler without an
// audit sink. The record is refused (the host pauses on the cmd-error)
// instead of being acknowledged as if it had been persisted.
var errNoAuditSink = errors.New("relay: no audit sink configured")

// auditGate is one session's audit serialization lock. waiters counts the
// goroutines holding or queueing on mu, all guarded by Handler.mu, so the
// handler can drop the map entry once the session has no audit work left.
type auditGate struct {
	mu      sync.Mutex
	waiters int
}

// lockAudit takes the gate that serializes one session's durable audit writes
// and pending tracking. Only goroutines of that session wait on it: another
// session's sink call (an fsync on a slow disk in production) cannot hold it
// up. Handler.mu is released before blocking and is never held while waiting
// on a gate. The caller must pair it with unlockAudit.
func (h *Handler) lockAudit(sessionID string) *auditGate {
	h.mu.Lock()
	g := h.auditGates[sessionID]
	if g == nil {
		g = &auditGate{}
		h.auditGates[sessionID] = g
	}
	g.waiters++
	h.mu.Unlock()
	g.mu.Lock()
	return g
}

// unlockAudit releases a gate taken by lockAudit and removes the map entry
// once no goroutine holds or waits for it, so finished sessions do not
// accumulate locks. Removing the entry only at zero waiters is what keeps the
// gate identity stable while any record of that session is in flight.
func (h *Handler) unlockAudit(sessionID string, g *auditGate) {
	g.mu.Unlock()
	h.mu.Lock()
	g.waiters--
	if g.waiters == 0 && h.auditGates[sessionID] == g {
		delete(h.auditGates, sessionID)
	}
	h.mu.Unlock()
}

// persistAudit writes one record through the configured sink. It has no
// internal locking; callers hold the session's audit gate when ordering
// against finishSession matters.
func (h *Handler) persistAudit(phase auditPhase, kind, sessionID string, raw json.RawMessage) error {
	if h.cfg.Audit == nil {
		return errNoAuditSink
	}
	switch {
	case kind == auditKindFile && phase == auditStart:
		return h.cfg.Audit.RecordFileStart(sessionID, raw)
	case kind == auditKindFile:
		return h.cfg.Audit.RecordFileResult(sessionID, raw)
	case phase == auditStart:
		return h.cfg.Audit.RecordCommandStart(sessionID, raw)
	default:
		return h.cfg.Audit.RecordCommandResult(sessionID, raw)
	}
}

// Per-session caps on started-but-unfinished records, so a misbehaving host
// cannot grow relay bookkeeping without bound. Both caps match the host's own
// admission bounds: maxInflightRequests (64) for commands and
// MaxOpenFileTransfers (64) for file transfers. The host registers a pending
// result before releasing its in-flight count or transfer slot, so a new
// start cannot overtake the previous result in the gap between completion and
// result; a compliant host that opens several shell channels at once can
// therefore never be refused by the relay, while a misbehaving one is still
// bounded.
const (
	maxPendingFilesPerSession    = 64
	maxPendingCommandsPerSession = 64
)

// errTooManyPendingRecords refuses a start record once the session has the
// maximum number of unfinished records.
var errTooManyPendingRecords = errors.New("在途审计记录过多")

// beginAuditRecord persists a start record and tracks the pending id as one
// step under the session's audit gate. If the session ended before the record
// became durable, the start is immediately followed by an unknown result and no
// ack is sent.
func (h *Handler) beginAuditRecord(sessionID, kind string, id uint64, raw json.RawMessage) (closed bool, err error) {
	closed, err = h.recordStartLocked(sessionID, kind, id, raw)
	if err != nil {
		return false, err
	}
	if closed {
		// Settle outside the gate: this write is a sink call too, and the
		// session is already closed, so nothing later depends on its order.
		h.recordUnknown(kind, sessionID, id)
		return true, nil
	}
	return false, nil
}

// recordStartLocked is beginAuditRecord's durable step: the pending cap check,
// the start persistence and the pending entry run under the session's gate so
// finishSession's snapshot either sees the pending id or sees the session
// already closed.
func (h *Handler) recordStartLocked(sessionID, kind string, id uint64, raw json.RawMessage) (closed bool, err error) {
	g := h.lockAudit(sessionID)
	defer h.unlockAudit(sessionID, g)
	h.mu.Lock()
	pending := 0
	for key := range h.pending[sessionID] {
		if key.kind == kind {
			pending++
		}
	}
	h.mu.Unlock()
	limit := maxPendingCommandsPerSession
	if kind == auditKindFile {
		limit = maxPendingFilesPerSession
	}
	if pending >= limit {
		return false, errTooManyPendingRecords
	}
	if err := h.persistAudit(auditStart, kind, sessionID, raw); err != nil {
		return false, err
	}
	closed = h.sessionClosed(sessionID)
	if !closed {
		h.trackPending(sessionID, kind, id, true)
	}
	return closed, nil
}

// errResultWithoutStart refuses an audit result whose id has no open start.
// Without the check a modified host could write a result line with only an
// exit code and no command text (or a file outcome with no path).
var errResultWithoutStart = errors.New("relay: audit result without a start")

// finishAuditRecord persists a result and clears the pending id under the
// session's audit gate. The id must have an open start: a result without one is
// refused so the audit trail never holds an outcome without its command or
// transfer. A failed write keeps the pending entry so the close sweep still
// records it as unknown.
func (h *Handler) finishAuditRecord(sessionID, kind string, id uint64, raw json.RawMessage) error {
	g := h.lockAudit(sessionID)
	defer h.unlockAudit(sessionID, g)
	h.mu.Lock()
	_, started := h.pending[sessionID][pendingKey{kind, id}]
	h.mu.Unlock()
	if !started {
		return errResultWithoutStart
	}
	if err := h.persistAudit(auditResult, kind, sessionID, raw); err != nil {
		return err
	}
	h.trackPending(sessionID, kind, id, false)
	return nil
}

// sessionClosed reports whether the store has already closed the session.
func (h *Handler) sessionClosed(sessionID string) bool {
	sess, ok := h.st.Get(sessionID)
	return !ok || sess.State == StateClosed
}

func (h *Handler) trackPending(sessionID, kind string, id uint64, add bool) {
	key := pendingKey{kind, id}
	h.mu.Lock()
	defer h.mu.Unlock()
	if add {
		if h.pending[sessionID] == nil {
			h.pending[sessionID] = make(map[pendingKey]struct{})
		}
		h.pending[sessionID][key] = struct{}{}
		return
	}
	if m := h.pending[sessionID]; m != nil {
		delete(m, key)
	}
}

func (h *Handler) recordUnknown(kind, sessionID string, id uint64) {
	if h.cfg.Audit == nil {
		return
	}
	var err error
	if kind == auditKindFile {
		err = h.cfg.Audit.RecordFileUnknown(sessionID, id)
	} else {
		err = h.cfg.Audit.RecordCommandUnknown(sessionID, id)
	}
	if err != nil {
		h.logger.Printf("relay: audit unknown record failed for session %s: %v", Fingerprint(sessionID), err)
	}
}

// ackAudit reports a failed ack write so a full urgent send queue (which ends
// the connection) is visible in the relay log instead of looking like a
// silent disconnect. Audit frames are handled serially per session, so at most
// one ack per session is in flight; the overflow that closes a peer comes from
// stream or teardown traffic, and the close reason names it.
func (h *Handler) ackAudit(p *peer, ctx context.Context, kind string, id uint64, phase string) error {
	ackRaw, _ := json.Marshal(ackPayload{Kind: kind, ID: id, Phase: phase})
	return writePeer(ctx, p, proto.Frame{Type: proto.FrameAck, JSON: ackRaw})
}

func (h *Handler) refuseAudit(p *peer, ctx context.Context) {
	h.refuseAuditReason(p, ctx, "audit-unavailable")
}

// refuseAuditReason sends the host a cmd-error control frame naming why its
// audit record was refused.
func (h *Handler) refuseAuditReason(p *peer, ctx context.Context, reason string) {
	raw, _ := json.Marshal(map[string]string{"reason": reason})
	_ = writePeer(ctx, p, proto.Frame{Type: proto.FrameCmdError, JSON: raw})
}

// refuseAuditRecord refuses one audit record, naming its (kind, id) so the
// host can settle just that operation instead of pausing the session: a start
// refused by the per-session pending cap, or a result whose start is no
// longer pending (the close sweep already settled it as unknown).
func (h *Handler) refuseAuditRecord(p *peer, ctx context.Context, kind string, id uint64, reason string) {
	raw, _ := json.Marshal(struct {
		Reason string `json:"reason"`
		Kind   string `json:"kind"`
		ID     uint64 `json:"id"`
	}{Reason: reason, Kind: kind, ID: id})
	_ = writePeer(ctx, p, proto.Frame{Type: proto.FrameCmdError, JSON: raw})
}

// finishSession records interrupted commands and file transfers as unknown
// and drops pending bookkeeping. The snapshot is taken under the session's
// audit gate so a record of that session that was durable before the close is
// always included, while other sessions keep writing their own records. Safe to
// call more than once.
func (h *Handler) finishSession(sessionID string) {
	g := h.lockAudit(sessionID)
	h.mu.Lock()
	keys := h.pending[sessionID]
	delete(h.pending, sessionID)
	h.mu.Unlock()
	h.unlockAudit(sessionID, g)
	for key := range keys {
		h.recordUnknown(key.kind, sessionID, key.id)
	}
}

func (h *Handler) hostGone(sessionID string) {
	h.hostGoneWith(sessionID, "")
}

// hostGoneWith closes the session because the host side ended. reason may be
// empty for an ordinary disconnect; an overflow recorded on the peer's
// dispatch is passed through instead so the audit record and console show the
// real cause.
func (h *Handler) hostGoneWith(sessionID, reason string) {
	h.mu.Lock()
	if sp := h.peers[sessionID]; sp != nil {
		sp.hostGone = true
	}
	h.mu.Unlock()
	_ = h.st.SetHostConnected(sessionID, false)
	h.finishSession(sessionID)
	if reason == "" {
		reason = h.overflowReason(sessionID)
	}
	if reason == "" {
		reason = "host-lost"
	}
	_ = h.st.Close(sessionID, reason)
}

func (h *Handler) agentGone(sessionID string) {
	h.agentGoneWith(sessionID, "")
}

func (h *Handler) agentGoneWith(sessionID, reason string) {
	h.finishSession(sessionID)
	if reason == "" {
		reason = h.overflowReason(sessionID)
	}
	if reason == "" {
		reason = "agent-lost"
	}
	_ = h.st.Close(sessionID, reason)
}

// overflowReason reports a stream/control overflow recorded on either live
// peer, so the bridge's two copies cannot race an overflow into a misleading
// "lost" close: the side that reports first still names the real cause.
func (h *Handler) overflowReason(sessionID string) string {
	h.mu.Lock()
	sp := h.peers[sessionID]
	var peers []*peer
	if sp != nil {
		peers = []*peer{sp.host, sp.agent}
	}
	h.mu.Unlock()
	for _, p := range peers {
		if p == nil || p.dispatch == nil {
			continue
		}
		switch p.dispatch.Reason() {
		case proto.CloseReasonStreamBackpressure, proto.CloseReasonControlOverflow, proto.CloseReasonControlSendOverflow:
			return p.dispatch.Reason()
		}
	}
	return ""
}

// peerCloseReason maps a peer's recorded close reason to the session reason.
// A heartbeat close maps to heartbeat-timeout (and is sent to the other side)
// instead of host-lost or agent-lost, except that overflow reasons the relay
// produced itself take precedence: a ping enqueue can overflow the control
// send queue, which also marks the peer heartbeat-failed. Overflows also
// replace the caller's transport fallback; a genuine socket drop keeps naming
// the peer that disappeared.
func peerCloseReason(p *peer, fallback string) string {
	if p == nil {
		return fallback
	}
	if p.dispatch != nil {
		switch p.dispatch.Reason() {
		case proto.CloseReasonStreamBackpressure, proto.CloseReasonControlOverflow, proto.CloseReasonControlSendOverflow:
			// A ping enqueue hitting a full control send queue finishes
			// Dispatch as control-send-overflow and pingPeer also sets
			// heartbeatFailed on the same error; the overflow is the cause.
			return p.dispatch.Reason()
		}
	}
	if p.heartbeatFailed.Load() {
		return "heartbeat-timeout"
	}
	if p.dispatch == nil {
		return fallback
	}
	if p.dispatch.Reason() == "write-failed" && p.sendingPing.Load() {
		// The heartbeat's own ping write failed and Dispatch closed the
		// connection before the heartbeat loop could mark the peer.
		return "heartbeat-timeout"
	}
	return fallback
}

// addPeer records a live connection for the session and reports whether the
// session was still open. The entry is kept until teardown so a later close
// still reaches both sides.
//
// A connection that arrives after the session closed is not retained: the
// close notification may have fanned out already, so nothing would ever close
// it. It is closed here with the recorded session reason instead.
//
// Replacing another connection of the same role is a protocol violation
// (sessions have one host and one agent); the old connection is closed rather
// than left live and unreachable.
func (h *Handler) addPeer(sessionID string, p *peer) bool {
	h.mu.Lock()
	sp := h.peers[sessionID]
	if sp == nil {
		sp = &sessionPeers{}
		h.peers[sessionID] = sp
	}
	var replaced *peer
	if p.role == peerHost {
		replaced = sp.host
		sp.host = p
	} else {
		replaced = sp.agent
		sp.agent = p
	}
	if replaced == p {
		replaced = nil
	}
	h.mu.Unlock()
	if replaced != nil {
		replaced.close("replaced")
	}

	sess, ok := h.st.Get(sessionID)
	if ok && sess.State != StateClosed {
		return true
	}
	h.dropPeer(sessionID, p)
	reason := "session-closed"
	if ok && sess.CloseReason != "" {
		reason = sess.CloseReason
	}
	p.close(reason)
	return false
}

// dropPeer forgets one connection without closing anything; it runs when the
// owning handler returns so a session that never reaches Close cannot leave
// the peer behind.
func (h *Handler) dropPeer(sessionID string, p *peer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sp := h.peers[sessionID]
	if sp == nil {
		return
	}
	if sp.host == p {
		sp.host = nil
	}
	if sp.agent == p {
		sp.agent = nil
	}
	if sp.host == nil && sp.agent == nil {
		delete(h.peers, sessionID)
	}
}

// closeOnExit closes a peer when its handler returns. The session record is
// authoritative: if the session already closed (the other side dropped, the
// bridge failed, or the store expired it) the peer must see that reason on the
// wire instead of the handler's generic fallback. The fallback is only for
// connections that never joined a session.
func (h *Handler) closeOnExit(sessionID, fallback string, p *peer) {
	if sessionID != "" {
		if sess, ok := h.st.Get(sessionID); ok && sess.State == StateClosed && sess.CloseReason != "" {
			p.close(sess.CloseReason)
			return
		}
	}
	p.close(fallback)
}

// liveHost reports the host connection of a session, or nil once the host has
// dropped.
func (h *Handler) liveHost(sessionID string) *peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sp := h.peers[sessionID]; sp != nil && !sp.hostGone {
		return sp.host
	}
	return nil
}

// teardown is the store close subscriber: it closes both peers with the
// session's close reason and records interrupted commands as unknown. The
// peers are taken out of the map only here, after the close, so a peer that
// reported its own disconnect first cannot hide the other side.
//
// teardown waits for both closes because callers rely on it being settled,
// such as shutdown draining the store's close subscribers before the audit
// file closes. The closes run concurrently so the budget stays at one peer:
// peer.close allows 2s for the close frame plus Dispatch.Close's 2s reader and
// 2s writer waits, roughly 6s per peer.
func (h *Handler) teardown(sessionID, reason string) {
	h.mu.Lock()
	sp := h.peers[sessionID]
	delete(h.peers, sessionID)
	h.mu.Unlock()

	var wg sync.WaitGroup
	closePeer := func(p *peer) {
		if p == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.close(reason)
		}()
	}
	if sp != nil {
		closePeer(sp.host)
		closePeer(sp.agent)
	}
	h.finishSession(sessionID)
	wg.Wait()
}

// Default heartbeat timings. The relay pings every 30s and expects a pong
// within 10s; the ping write and the pong wait each get their own bound so a
// slow write cannot eat the peer's reply window.
const (
	DefaultHeartbeatInterval = 30 * time.Second
	DefaultHeartbeatTimeout  = 10 * time.Second
)

// heartbeat pings the peer every interval. A peer that declared the pong
// capability must answer within timeout; a peer that predates the capability
// keeps the old rule where a successful ping write is the liveness proof. A
// ping that cannot be written, or a pong that does not arrive in time, closes
// the peer as heartbeat-timeout, so a half-dead connection (NAT drop, pulled
// cable) is detected on the next tick instead of waiting for a TCP timeout or
// the session TTL. The peer answers pings in its protocol layer (Dispatch), so
// host and agent both reply without their own control loop.
func heartbeat(ctx context.Context, p *peer, interval, timeout time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := pingPeer(ctx, p, timeout); err != nil {
				if ctx.Err() != nil {
					// The session is ending on its own; do not overwrite the
					// recorded close reason with a heartbeat timeout.
					return
				}
				p.heartbeatFailed.Store(true)
				p.close("heartbeat-timeout")
				return
			}
		}
	}
}

// pingPeer sends one ping and checks liveness. A peer that declared the pong
// capability waits up to timeout for its pong; a legacy peer without the
// capability treats a successful ping write as proof of life, matching the
// pre-negotiation relay behaviour. Both forms bound the write itself so a
// stuck connection is still closed as heartbeat-timeout.
func pingPeer(ctx context.Context, p *peer, timeout time.Duration) error {
	// Drop a stale pong from an earlier round so it cannot satisfy this one.
	select {
	case <-p.pong:
	default:
	}
	p.sendingPing.Store(true)
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	err := p.dispatch.SendControlSync(writeCtx, proto.Frame{Type: proto.FramePing})
	cancelWrite()
	if err != nil {
		if ctx.Err() == nil {
			p.heartbeatFailed.Store(true)
		}
		p.sendingPing.Store(false)
		return err
	}
	p.sendingPing.Store(false)
	if !p.requiresPong {
		return nil
	}
	pongCtx, cancelPong := context.WithTimeout(ctx, timeout)
	defer cancelPong()
	select {
	case <-p.pong:
		return nil
	case <-pongCtx.Done():
		return pongCtx.Err()
	}
}

func registerErrorReason(err error) string {
	switch {
	case errors.Is(err, ErrRateLimited):
		return "rate-limited"
	case errors.Is(err, ErrTooManyPending):
		return "too-many-pending"
	default:
		return "registration-failed"
	}
}

func tokenErrorReason(err error) string {
	switch {
	case errors.Is(err, ErrTokenUsed):
		return "token-used"
	case errors.Is(err, ErrTokenExpired):
		return "token-expired"
	case errors.Is(err, ErrTokenInvalid):
		return "token-invalid"
	case errors.Is(err, ErrInvalidState):
		return "session-not-ready"
	default:
		return "rejected"
	}
}

// handshakeKind names one WebSocket entry point. The in-flight handshake
// budget is kept per kind: the two endpoints are independent entry paths, and
// exhausting one must not refuse the other. The constants are the indexes
// into Handler.handshakes.
type handshakeKind uint8

const (
	handshakeHost handshakeKind = iota
	handshakeAgent
)

// handshakeBudget is one entry point's allowance of upgrades that have not
// completed their first frame yet.
type handshakeBudget struct {
	inflight  int
	perSource map[string]int
}

// acquireHandshake reserves one pre-upgrade slot for the endpoint kind. The
// slot is converted to the pending budget by Store.Register/ConsumeToken;
// every exit path must call the returned releaser exactly once.
func (h *Handler) acquireHandshake(kind handshakeKind, ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := &h.handshakes[kind]
	if b.inflight >= h.cfg.MaxInflightHandshakes {
		return false
	}
	if b.perSource[ip] >= h.cfg.MaxHandshakesPerSource {
		return false
	}
	b.inflight++
	b.perSource[ip]++
	return true
}

func (h *Handler) handshakeReleaser(kind handshakeKind, ip string) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			b := &h.handshakes[kind]
			b.inflight--
			if b.perSource[ip] <= 1 {
				delete(b.perSource, ip)
			} else {
				b.perSource[ip]--
			}
			h.mu.Unlock()
		})
	}
}

// maxAuthSources bounds the per-source failure table; the oldest entry is
// evicted when a new source would exceed it.
const maxAuthSources = 2048

func (h *Handler) authFailureExceeded(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	h.pruneFailuresLocked(now, false)
	list, ok := h.failures[ip]
	if !ok {
		return false
	}
	list = pruneTimes(list, now.Add(-h.cfg.AuthFailureWindow))
	if len(list) == 0 {
		delete(h.failures, ip)
		return false
	}
	h.failures[ip] = list
	return len(list) >= h.cfg.MaxAuthFailures
}

func (h *Handler) recordAuthFailure(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	h.pruneFailuresLocked(now, false)
	list := pruneTimes(h.failures[ip], now.Add(-h.cfg.AuthFailureWindow))
	h.failures[ip] = append(list, now)
	if len(h.failures) > maxAuthSources {
		h.evictOldestFailureLocked()
	}
}

// pruneFailures runs on the store janitor tick so expired sources are
// reclaimed even while no authentication requests arrive. Failure timestamps
// are stamped with cfg.Now, so expiry is always judged with that same clock;
// the janitor's store time is ignored.
func (h *Handler) pruneFailures(_ time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneFailuresLocked(h.cfg.Now(), true)
}

// pruneFailuresLocked drops expired timestamps and empty source keys on a
// lazy interval, so a stream of one-off sources cannot grow the table.
func (h *Handler) pruneFailuresLocked(now time.Time, force bool) {
	if !force && now.Sub(h.lastFailurePrune) < h.cfg.AuthFailureWindow {
		return
	}
	h.lastFailurePrune = now
	cutoff := now.Add(-h.cfg.AuthFailureWindow)
	for ip, list := range h.failures {
		list = pruneTimes(list, cutoff)
		if len(list) == 0 {
			delete(h.failures, ip)
			continue
		}
		h.failures[ip] = list
	}
}

func (h *Handler) evictOldestFailureLocked() {
	var oldestIP string
	var oldest time.Time
	for ip, list := range h.failures {
		if len(list) == 0 {
			delete(h.failures, ip)
			continue
		}
		if oldestIP == "" || list[len(list)-1].Before(oldest) {
			oldestIP = ip
			oldest = list[len(list)-1]
		}
	}
	if oldestIP != "" {
		delete(h.failures, oldestIP)
	}
}

// failureSources reports the number of tracked sources. Used by tests.
func (h *Handler) failureSources() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.failures)
}

func (h *Handler) clearAuthFailures(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.failures, ip)
}

func pruneTimes(list []time.Time, cutoff time.Time) []time.Time {
	out := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}
