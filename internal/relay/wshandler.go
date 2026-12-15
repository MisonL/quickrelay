package relay

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
)

type pubkeyPayload struct {
	Pubkey string `json:"pubkey"`
}

type registeredPayload struct {
	Code      string `json:"code"`
	SessionID string `json:"session_id"`
}

type readyPayload struct {
	SessionID string `json:"session_id"`
}

type helloPayload struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Version   string `json:"version"`
	SessionID string `json:"session_id,omitempty"`
}

// Handler serves the host and agent WebSocket endpoints and bridges their
// binary frames once a session is paired.
type Handler struct {
	st  *Store
	cfg HandlerConfig
	mux *http.ServeMux

	mu         sync.Mutex
	hosts      map[string]*peer
	agents     map[string]*peer
	lostTimers map[string]*time.Timer
	failures   map[string][]time.Time
	closed     bool
}

// HandlerConfig tunes matchmaking, reconnect and rate limiting. Zero values
// select the documented defaults (60s reconnect, 10 failures/minute).
type HandlerConfig struct {
	ReconnectWindow  time.Duration
	RateLimitWindow  time.Duration
	MaxInvalidTokens int
	Now              func() time.Time
	Upgrader         Upgrader
	Audit            AuditSink
}

// Upgrader performs the HTTP to WebSocket upgrade.
type Upgrader func(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error)

// AuditSink receives command audit frames reported by hosts.
type AuditSink interface {
	RecordCommand(sessionID string, payload json.RawMessage)
}

// NewHandler builds the matchmaking HTTP handler.
func NewHandler(st *Store, cfg HandlerConfig) *Handler {
	if cfg.ReconnectWindow <= 0 {
		cfg.ReconnectWindow = 60 * time.Second
	}
	if cfg.RateLimitWindow <= 0 {
		cfg.RateLimitWindow = time.Minute
	}
	if cfg.MaxInvalidTokens <= 0 {
		cfg.MaxInvalidTokens = 10
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Upgrader == nil {
		cfg.Upgrader = defaultUpgrader
	}
	h := &Handler{
		st:         st,
		cfg:        cfg,
		mux:        http.NewServeMux(),
		hosts:      make(map[string]*peer),
		agents:     make(map[string]*peer),
		lostTimers: make(map[string]*time.Timer),
		failures:   make(map[string][]time.Time),
	}
	h.mux.HandleFunc("GET /ws/host", h.handleHost)
	h.mux.HandleFunc("GET /ws/agent", h.handleAgent)
	return h
}

func defaultUpgrader(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	return websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
}

// ServeHTTP dispatches to the matchmaking routes.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

// Close stops reconnect timers. Active connections keep running until their
// peers disconnect.
func (h *Handler) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for id, timer := range h.lostTimers {
		timer.Stop()
		delete(h.lostTimers, id)
	}
}

func (h *Handler) handleHost(w http.ResponseWriter, r *http.Request) {
	ws, err := h.cfg.Upgrader(w, r)
	if err != nil {
		return
	}
	p := newPeer("", ws)
	defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()

	ctx, cancel := withTimeout(10 * time.Second)
	f, err := p.pc.ReadFrame(ctx)
	cancel()
	if err != nil {
		closeWithReason(p, "protocol-error")
		return
	}
	if f.Type != proto.FrameHello {
		closeWithReason(p, "protocol-error")
		return
	}
	var hello helloPayload
	if err := json.Unmarshal(f.JSON, &hello); err != nil {
		closeWithReason(p, "protocol-error")
		return
	}

	var sess *Session
	if hello.SessionID != "" {
		// Host reconnecting inside the host-lost window.
		existing, ok := h.st.Get(hello.SessionID)
		if !ok {
			closeWithReason(p, "session-not-found")
			return
		}
		if existing.State == StateClosed {
			closeWithReason(p, "session-closed")
			return
		}
		sess = existing
	} else {
		sess = h.st.Register(HostInfo{
			Hostname: hello.Hostname,
			OS:       hello.OS,
			Arch:     hello.Arch,
			Version:  hello.Version,
			RemoteIP: clientIP(r),
		})
	}
	p.id = sess.ID

	h.mu.Lock()
	h.hosts[sess.ID] = p
	h.cancelLostLocked(sess.ID)
	agent := h.agents[sess.ID]
	h.mu.Unlock()

	regRaw, _ := json.Marshal(registeredPayload{Code: sess.Code, SessionID: sess.ID})
	ctx, cancel = withTimeout(10 * time.Second)
	err = p.pc.WriteFrame(ctx, proto.Frame{Type: proto.FrameRegistered, JSON: regRaw})
	cancel()
	if err != nil {
		h.hostLost(sess.ID, p)
		return
	}
	// Resume: the agent may already be waiting for us.
	if agent != nil {
		sendAgentPubkey(p, sess.AgentPubkey)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	go heartbeat(runCtx, p)

	for {
		f, err := p.pc.ReadFrame(runCtx)
		if err != nil {
			h.hostLost(sess.ID, p)
			return
		}
		switch f.Type {
		case proto.FrameData:
			h.forwardToAgent(sess.ID, f)
		case proto.FrameCmd:
			if h.cfg.Audit != nil && len(f.JSON) > 0 {
				h.cfg.Audit.RecordCommand(sess.ID, f.JSON)
			}
		case proto.FrameClose:
			h.hostLost(sess.ID, p)
			return
		case proto.FramePing:
			// Application-level pings are answered with a ping frame.
			pong, _ := json.Marshal(pingPayload{})
			ctx, cancel := withTimeout(10 * time.Second)
			_ = p.pc.WriteFrame(ctx, proto.Frame{Type: proto.FramePing, JSON: pong})
			cancel()
		}
	}
}

type pingPayload struct{}

func (h *Handler) handleAgent(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if h.rateLimited(ip) {
		http.Error(w, "too many invalid tokens", http.StatusTooManyRequests)
		return
	}
	ws, err := h.cfg.Upgrader(w, r)
	if err != nil {
		return
	}
	p := newPeer("", ws)
	defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()

	token := r.URL.Query().Get("token")
	if token == "" {
		h.recordFailure(ip)
		closeWithReason(p, "missing-token")
		return
	}
	sess, err := h.st.ConsumeToken(token)
	if err != nil {
		h.recordFailure(ip)
		closeWithReason(p, tokenErrorReason(err))
		return
	}
	p.id = sess.ID

	readyRaw, _ := json.Marshal(readyPayload{SessionID: sess.ID})
	ctx, cancel := withTimeout(10 * time.Second)
	err = p.pc.WriteFrame(ctx, proto.Frame{Type: proto.FrameReady, JSON: readyRaw})
	cancel()
	if err != nil {
		closeWithReason(p, "protocol-error")
		return
	}

	ctx, cancel = withTimeout(10 * time.Second)
	f, err := p.pc.ReadFrame(ctx)
	cancel()
	if err != nil || f.Type != proto.FrameAgentHello {
		closeWithReason(p, "protocol-error")
		return
	}
	var hello pubkeyPayload
	if err := json.Unmarshal(f.JSON, &hello); err != nil || hello.Pubkey == "" {
		closeWithReason(p, "protocol-error")
		return
	}
	if err := h.st.AttachAgent(sess.ID, hello.Pubkey); err != nil {
		closeWithReason(p, tokenErrorReason(err))
		return
	}

	h.mu.Lock()
	h.agents[sess.ID] = p
	host := h.hosts[sess.ID]
	h.mu.Unlock()
	if host != nil {
		sendAgentPubkey(host, hello.Pubkey)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	go heartbeat(runCtx, p)

	for {
		f, err := p.pc.ReadFrame(runCtx)
		if err != nil {
			h.agentLost(sess.ID, p)
			return
		}
		switch f.Type {
		case proto.FrameData:
			h.forwardToHost(sess.ID, f)
		case proto.FrameClose:
			h.agentLost(sess.ID, p)
			return
		}
	}
}

func tokenErrorReason(err error) string {
	switch err {
	case ErrTokenUsed:
		return "token-used"
	case ErrTokenExpired:
		return "token-expired"
	case ErrTokenInvalid:
		return "token-invalid"
	case ErrSessionClosed:
		return "session-closed"
	default:
		return "rejected"
	}
}

func (h *Handler) forwardToAgent(id string, f proto.Frame) {
	h.mu.Lock()
	dst := h.agents[id]
	h.mu.Unlock()
	forwardBinary(dst, f)
}

func (h *Handler) forwardToHost(id string, f proto.Frame) {
	h.mu.Lock()
	dst := h.hosts[id]
	h.mu.Unlock()
	forwardBinary(dst, f)
}

// hostLost handles a dropped host connection: notify the agent, keep the
// session open for the reconnect window, then tear it down.
func (h *Handler) hostLost(id string, p *peer) {
	sess, ok := h.st.Get(id)
	if !ok || sess.State == StateClosed {
		return
	}

	h.mu.Lock()
	if h.hosts[id] == p {
		delete(h.hosts, id)
	}
	agent := h.agents[id]
	delete(h.agents, id)
	if h.closed {
		h.mu.Unlock()
		return
	}
	if sess.State == StatePending {
		h.mu.Unlock()
		_ = h.st.Close(id, "host-lost")
		if agent != nil {
			closeWithReason(agent, "host-lost")
		}
		return
	}
	if h.lostTimers[id] == nil {
		h.lostTimers[id] = time.AfterFunc(h.cfg.ReconnectWindow, func() { h.expireLost(id) })
	}
	h.mu.Unlock()

	if agent != nil {
		closeWithReason(agent, "host-lost")
	}
}

// agentLost handles a dropped agent connection: the session ends immediately.
func (h *Handler) agentLost(id string, p *peer) {
	h.mu.Lock()
	if h.agents[id] == p {
		delete(h.agents, id)
	}
	host := h.hosts[id]
	delete(h.hosts, id)
	if timer, ok := h.lostTimers[id]; ok {
		timer.Stop()
		delete(h.lostTimers, id)
	}
	h.mu.Unlock()

	sess, ok := h.st.Get(id)
	if ok && sess.State != StateClosed {
		_ = h.st.Close(id, "agent-lost")
	}
	if host != nil {
		closeWithReason(host, "agent-lost")
	}
}

// expireLost tears a session down once the host reconnect window elapsed.
func (h *Handler) expireLost(id string) {
	h.mu.Lock()
	delete(h.lostTimers, id)
	agent := h.agents[id]
	delete(h.agents, id)
	h.mu.Unlock()

	sess, ok := h.st.Get(id)
	if ok && sess.State != StateClosed {
		_ = h.st.Close(id, "host-lost")
	}
	if agent != nil {
		closeWithReason(agent, "host-lost")
	}
}

func (h *Handler) cancelLostLocked(id string) {
	if timer, ok := h.lostTimers[id]; ok {
		timer.Stop()
		delete(h.lostTimers, id)
	}
}

func (h *Handler) rateLimited(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	list := pruneFailures(h.failures[ip], now.Add(-h.cfg.RateLimitWindow))
	h.failures[ip] = list
	return len(list) >= h.cfg.MaxInvalidTokens
}

func (h *Handler) recordFailure(ip string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	list := pruneFailures(h.failures[ip], now.Add(-h.cfg.RateLimitWindow))
	h.failures[ip] = append(list, now)
}

func pruneFailures(list []time.Time, cutoff time.Time) []time.Time {
	out := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
