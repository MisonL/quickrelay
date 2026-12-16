package relay

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/clientip"
	"github.com/MisonL/quickrelay/internal/proto"
)

// AuditWriter receives two-phase command audit reports from hosts. Start
// must return nil only after the record is durable; the relay then acks the
// host. A start that cannot be persisted produces a cmd-error control frame.
type AuditWriter interface {
	RecordCommandStart(sessionID string, payload json.RawMessage) error
	RecordCommandResult(sessionID string, payload json.RawMessage) error
	RecordCommandUnknown(sessionID string, commandID uint64) error
}

// HandlerConfig tunes handshake timeouts, audit delivery and auth failure
// limits. Zero values select the documented defaults.
type HandlerConfig struct {
	Audit             AuditSink
	Now               func() time.Time
	HandshakeTimeout  time.Duration
	MaxAuthFailures   int
	AuthFailureWindow time.Duration
	// TrustedProxyHeader enables per-source limits keyed by this header
	// (for example "X-Forwarded-For"). Empty ignores forwarded headers.
	TrustedProxyHeader string
	// MaxInflightHandshakes caps upgrades that have not completed their
	// first frame. MaxHandshakesPerSource caps the same per source.
	MaxInflightHandshakes  int
	MaxHandshakesPerSource int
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
	h := &Handler{
		st:          st,
		cfg:         cfg,
		peers:       make(map[string]*sessionPeers),
		pending:     make(map[string]map[uint64]struct{}),
		failures:    make(map[string][]time.Time),
		handshakeIP: make(map[string]int),
		logger:      log.Default(),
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

	mu               sync.Mutex
	peers            map[string]*sessionPeers
	pending          map[string]map[uint64]struct{}
	failures         map[string][]time.Time
	handshakes       int
	handshakeIP      map[string]int
	lastFailurePrune time.Time
	logger           *log.Logger
}

// sessionPeers holds the live connections of one session. Entries survive a
// peer's own disconnect so teardown can still close the other side; only
// teardown removes them.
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
}

func newPeer(id string, role peerRole, fc proto.FrameConn, dispatch *proto.Dispatch) *peer {
	return &peer{id: id, role: role, fc: fc, dispatch: dispatch}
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
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Version    string `json:"version"`
	HostPubkey string `json:"host_pubkey"`
}

type agentHello struct {
	Token  string `json:"token"`
	Pubkey string `json:"pubkey"`
}

type registeredPayload struct {
	Code      string `json:"code"`
	SessionID string `json:"session_id"`
}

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
	ID    uint64 `json:"id"`
	Phase string `json:"phase,omitempty"`
}

type cmdAuditPayload struct {
	Phase string `json:"phase"`
	ID    uint64 `json:"id"`
	Text  string `json:"text,omitempty"`
	Exit  int    `json:"exit,omitempty"`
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
	ip := clientip.ClientIP(r, h.cfg.TrustedProxyHeader)
	if !h.acquireHandshake(ip) {
		http.Error(w, "too many pending handshakes", http.StatusTooManyRequests)
		return
	}
	release := h.handshakeReleaser(ip)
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
	f, err := dispatch.ReadControl(hsCtx)
	cancelHS()
	if err != nil {
		return
	}
	if f.Type != proto.FrameHello {
		p.close("protocol-error")
		return
	}
	var hello hostHello
	if err := json.Unmarshal(f.JSON, &hello); err != nil || hello.HostPubkey == "" {
		p.close("protocol-error")
		return
	}
	sess, err := h.st.Register(HostInfo{
		Hostname:   hello.Hostname,
		OS:         hello.OS,
		Arch:       hello.Arch,
		Version:    hello.Version,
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

	regRaw, _ := json.Marshal(registeredPayload{Code: sess.Code, SessionID: sess.ID})
	writeCtx, cancelWrite := context.WithTimeout(runCtx, 10*time.Second)
	err = dispatch.SendControl(writeCtx, proto.Frame{Type: proto.FrameRegistered, JSON: regRaw})
	cancelWrite()
	if err != nil {
		h.hostGone(sess.ID)
		return
	}

	go heartbeat(runCtx, p)

	for {
		f, err := dispatch.ReadControl(runCtx)
		if err != nil {
			h.hostGone(sess.ID)
			return
		}
		switch f.Type {
		case proto.FrameCmd:
			h.handleAuditFrame(sess.ID, p, runCtx, f.JSON)
		case proto.FrameClose:
			h.hostGone(sess.ID)
			return
		}
	}
}

func (h *Handler) handleAgent(w http.ResponseWriter, r *http.Request) {
	ip := clientip.ClientIP(r, h.cfg.TrustedProxyHeader)
	if h.authFailureExceeded(ip) {
		http.Error(w, "too many failed authentications", http.StatusTooManyRequests)
		return
	}
	if !h.acquireHandshake(ip) {
		http.Error(w, "too many pending handshakes", http.StatusTooManyRequests)
		return
	}
	release := h.handshakeReleaser(ip)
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
	f, err := dispatch.ReadControl(hsCtx)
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
		h.agentGone(sess.ID)
		return
	}

	host := h.liveHost(sess.ID)
	pubRaw, _ := json.Marshal(pubkeyPayload{
		Pubkey:   hello.Pubkey,
		Deadline: sess.Deadline.UTC().Format(time.RFC3339),
	})
	if host != nil {
		if err := writePeer(runCtx, host, proto.Frame{Type: proto.FrameAgentPubkey, JSON: pubRaw}); err != nil {
			h.hostGone(sess.ID)
			return
		}
	}

	if host == nil {
		h.agentGone(sess.ID)
		return
	}
	go h.bridge(sess.ID, host, p)

	go heartbeat(runCtx, p)
	for {
		f, err := dispatch.ReadControl(runCtx)
		if err != nil {
			h.agentGone(sess.ID)
			return
		}
		if f.Type == proto.FrameClose {
			h.agentGone(sess.ID)
			return
		}
	}
}

// handleAuditFrame implements the relay side of the two-phase audit: a start
// record is written durably before the host receives its ack.
func (h *Handler) handleAuditFrame(sessionID string, p *peer, ctx context.Context, raw json.RawMessage) {
	var cmd cmdAuditPayload
	if err := json.Unmarshal(raw, &cmd); err != nil {
		return
	}
	switch cmd.Phase {
	case "start":
		if h.cfg.Audit != nil {
			if err := h.cfg.Audit.RecordCommandStart(sessionID, raw); err != nil {
				h.logger.Printf("relay: audit start failed for session %s: %v", Fingerprint(sessionID), err)
				reason, _ := json.Marshal(map[string]string{"reason": "audit-unavailable"})
				_ = writePeer(ctx, p, proto.Frame{Type: proto.FrameCmdError, JSON: reason})
				return
			}
		}
		h.mu.Lock()
		if h.pending[sessionID] == nil {
			h.pending[sessionID] = make(map[uint64]struct{})
		}
		h.pending[sessionID][cmd.ID] = struct{}{}
		h.mu.Unlock()
		ackRaw, _ := json.Marshal(ackPayload{ID: cmd.ID, Phase: "start"})
		_ = writePeer(ctx, p, proto.Frame{Type: proto.FrameAck, JSON: ackRaw})
	case "result":
		if h.cfg.Audit != nil {
			if err := h.cfg.Audit.RecordCommandResult(sessionID, raw); err != nil {
				h.logger.Printf("relay: audit result failed for session %s: %v", Fingerprint(sessionID), err)
				reason, _ := json.Marshal(map[string]string{"reason": "audit-unavailable"})
				_ = writePeer(ctx, p, proto.Frame{Type: proto.FrameCmdError, JSON: reason})
				return
			}
		}
		h.mu.Lock()
		if m := h.pending[sessionID]; m != nil {
			delete(m, cmd.ID)
		}
		h.mu.Unlock()
		ackRaw, _ := json.Marshal(ackPayload{ID: cmd.ID, Phase: "result"})
		_ = writePeer(ctx, p, proto.Frame{Type: proto.FrameAck, JSON: ackRaw})
	}
}

// finishSession records interrupted commands as unknown and drops pending
// bookkeeping. Safe to call more than once.
func (h *Handler) finishSession(sessionID string) {
	h.mu.Lock()
	ids := h.pending[sessionID]
	delete(h.pending, sessionID)
	h.mu.Unlock()
	if h.cfg.Audit != nil {
		for id := range ids {
			if err := h.cfg.Audit.RecordCommandUnknown(sessionID, id); err != nil {
				h.logger.Printf("relay: audit unknown record failed for session %s: %v", Fingerprint(sessionID), err)
			}
		}
	}
}

func (h *Handler) hostGone(sessionID string) {
	h.mu.Lock()
	if sp := h.peers[sessionID]; sp != nil {
		sp.hostGone = true
	}
	h.mu.Unlock()
	_ = h.st.SetHostConnected(sessionID, false)
	h.finishSession(sessionID)
	_ = h.st.Close(sessionID, "host-lost")
}

func (h *Handler) agentGone(sessionID string) {
	h.finishSession(sessionID)
	_ = h.st.Close(sessionID, "agent-lost")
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

// heartbeat sends an application-level ping every 30 seconds so idle
// sessions detect a dead edge; a failed ping closes the connection.
func heartbeat(ctx context.Context, p *peer) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := p.dispatch.SendControlSync(pingCtx, proto.Frame{Type: proto.FramePing})
			cancel()
			if err != nil {
				p.close("heartbeat-timeout")
				return
			}
		}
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

// acquireHandshake reserves one pre-upgrade slot. The slot is converted to
// the pending budget by Store.Register/ConsumeToken; every exit path must
// call the returned releaser exactly once.
func (h *Handler) acquireHandshake(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.handshakes >= h.cfg.MaxInflightHandshakes {
		return false
	}
	if h.handshakeIP[ip] >= h.cfg.MaxHandshakesPerSource {
		return false
	}
	h.handshakes++
	h.handshakeIP[ip]++
	return true
}

func (h *Handler) handshakeReleaser(ip string) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			h.handshakes--
			if h.handshakeIP[ip] <= 1 {
				delete(h.handshakeIP, ip)
			} else {
				h.handshakeIP[ip]--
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
