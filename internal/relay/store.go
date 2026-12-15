// Package relay implements the server side of QuickRelay: the in-memory
// session store with one-time tokens and TTL teardown, the WebSocket
// matchmaking handler and the byte bridge between host and agent.
package relay

import (
	"errors"
	"sync"
	"time"
)

// SessionState is the lifecycle state of one host/agent session.
type SessionState string

const (
	StatePending  SessionState = "pending"
	StateApproved SessionState = "approved"
	StateActive   SessionState = "active"
	StateClosed   SessionState = "closed"
)

// Sentinel errors returned by the store.
var (
	ErrSessionNotFound = errors.New("relay: session not found")
	ErrAlreadyApproved = errors.New("relay: session already approved")
	ErrSessionClosed   = errors.New("relay: session closed")
	ErrNotApproved     = errors.New("relay: session not approved")
	ErrTokenInvalid    = errors.New("relay: token invalid")
	ErrTokenUsed       = errors.New("relay: token already used")
	ErrTokenExpired    = errors.New("relay: token expired")
)

// HostInfo is what a host reports about itself on registration.
type HostInfo struct {
	Hostname string
	OS       string
	Arch     string
	Version  string
	RemoteIP string
}

// Session is the server-side record of one pairing session.
type Session struct {
	ID          string
	Code        string
	Hostname    string
	OS          string
	Arch        string
	Version     string
	RemoteIP    string
	State       SessionState
	AgentPubkey string
	CreatedAt   time.Time
	ApprovedAt  time.Time
	Deadline    time.Time
	ClosedAt    time.Time
	CloseReason string
}

// Config holds store timings and the externally visible base URL used to
// build remote links.
type Config struct {
	SessionTTL  time.Duration
	TokenTTL    time.Duration
	ExternalURL string
	// Now is the clock used for token expiry checks; nil means time.Now.
	Now func() time.Time
	// OnSessionEvent, when set, is called asynchronously for every session
	// registration ("registered") and close ("closed").
	OnSessionEvent func(Session, string)
}

// tokenEntry is one outstanding one-time token.
type tokenEntry struct {
	sessionID string
	expiresAt time.Time
	used      bool
}

// Store keeps sessions and one-time tokens in memory. All exported methods
// are safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	cfg      Config
	sessions map[string]*Session
	codes    map[string]string
	tokens   map[string]*tokenEntry
	timers   map[string]*time.Timer
	now      func() time.Time
}

// NewStore creates a store and starts per-session TTL timers as sessions
// register. Call Stop when the store is no longer needed.
func NewStore(cfg Config) *Store {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Store{
		cfg:      cfg,
		sessions: make(map[string]*Session),
		codes:    make(map[string]string),
		tokens:   make(map[string]*tokenEntry),
		timers:   make(map[string]*time.Timer),
		now:      now,
	}
}

// Stop cancels every pending TTL timer. The store remains readable.
func (s *Store) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, timer := range s.timers {
		timer.Stop()
		delete(s.timers, id)
	}
}

// Register creates a new pending session with a fresh pairing code.
func (s *Store) Register(info HostInfo) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	sess := &Session{
		ID:        newSessionID(),
		Hostname:  info.Hostname,
		OS:        info.OS,
		Arch:      info.Arch,
		Version:   info.Version,
		RemoteIP:  info.RemoteIP,
		State:     StatePending,
		CreatedAt: now,
		Deadline:  now.Add(s.cfg.SessionTTL),
	}
	for s.codes[sess.Code] != "" || sess.Code == "" {
		sess.Code = newPairingCode()
	}
	s.sessions[sess.ID] = sess
	s.codes[sess.Code] = sess.ID

	id := sess.ID
	s.timers[id] = time.AfterFunc(s.cfg.SessionTTL, func() {
		_ = s.Close(id, "ttl")
	})
	cp := copySession(sess)
	if s.cfg.OnSessionEvent != nil {
		go s.cfg.OnSessionEvent(*cp, "registered")
	}
	return cp
}

// Approve moves a pending session to approved and issues a one-time remote
// link token. Approving twice returns ErrAlreadyApproved.
func (s *Store) Approve(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[id]
	if !ok {
		return "", ErrSessionNotFound
	}
	switch sess.State {
	case StatePending:
	case StateClosed:
		return "", ErrSessionClosed
	default:
		return "", ErrAlreadyApproved
	}
	token, err := newToken()
	if err != nil {
		return "", err
	}
	s.pruneTokensLocked()
	s.tokens[token] = &tokenEntry{sessionID: id, expiresAt: s.now().Add(s.cfg.TokenTTL)}
	sess.State = StateApproved
	sess.ApprovedAt = s.now()
	return s.cfg.ExternalURL + "/r/" + token, nil
}

// IssueReconnect issues a fresh one-time token for an approved or active
// session whose host connection dropped inside the reconnect window.
func (s *Store) IssueReconnect(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[id]
	if !ok {
		return "", ErrSessionNotFound
	}
	switch sess.State {
	case StateApproved, StateActive:
	case StateClosed:
		return "", ErrSessionClosed
	default:
		return "", ErrNotApproved
	}
	token, err := newToken()
	if err != nil {
		return "", err
	}
	s.pruneTokensLocked()
	s.tokens[token] = &tokenEntry{sessionID: id, expiresAt: s.now().Add(s.cfg.TokenTTL)}
	return token, nil
}

// pruneTokensLocked drops redeemed or expired tokens. Callers hold s.mu.
func (s *Store) pruneTokensLocked() {
	now := s.now()
	for tok, entry := range s.tokens {
		if now.Sub(entry.expiresAt) > time.Hour {
			delete(s.tokens, tok)
		}
	}
}

// ConsumeToken atomically redeems a one-time token and returns the session
// it belongs to. A token can be consumed at most once.
func (s *Store) ConsumeToken(token string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.tokens[token]
	if !ok {
		return nil, ErrTokenInvalid
	}
	if !s.now().Before(entry.expiresAt) {
		return nil, ErrTokenExpired
	}
	if entry.used {
		return nil, ErrTokenUsed
	}
	entry.used = true
	sess, ok := s.sessions[entry.sessionID]
	if !ok {
		return nil, ErrTokenInvalid
	}
	if sess.State == StateClosed {
		return nil, ErrSessionClosed
	}
	return copySession(sess), nil
}

// AttachAgent records the agent's SSH public key and marks the session
// active. It returns ErrNotApproved if the session is still pending.
func (s *Store) AttachAgent(id, pubkey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	switch sess.State {
	case StateApproved, StateActive:
	case StateClosed:
		return ErrSessionClosed
	default:
		return ErrNotApproved
	}
	sess.AgentPubkey = pubkey
	sess.State = StateActive
	return nil
}

// Close terminates a session. Closing an already closed session is a no-op.
func (s *Store) Close(id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked(id, reason)
}

func (s *Store) closeLocked(id, reason string) error {
	sess, ok := s.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if sess.State == StateClosed {
		return nil
	}
	sess.State = StateClosed
	sess.ClosedAt = s.now()
	sess.CloseReason = reason
	cp := copySession(sess)
	delete(s.codes, sess.Code)
	if timer, ok := s.timers[id]; ok {
		timer.Stop()
		delete(s.timers, id)
	}
	if s.cfg.OnSessionEvent != nil {
		go s.cfg.OnSessionEvent(*cp, "closed")
	}
	return nil
}

// Get returns a copy of the session with the given ID.
func (s *Store) Get(id string) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil, false
	}
	return copySession(sess), true
}

// All returns a copy of every session the store has seen.
func (s *Store) All() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, copySession(sess))
	}
	sortSessions(out)
	return out
}

// Pending lists sessions waiting for approval.
func (s *Store) Pending() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Session
	for _, sess := range s.sessions {
		if sess.State == StatePending {
			out = append(out, copySession(sess))
		}
	}
	sortSessions(out)
	return out
}

// Active lists approved and active sessions, including ones whose host is
// temporarily disconnected and may reconnect inside the window.
func (s *Store) Active() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Session
	for _, sess := range s.sessions {
		if sess.State == StateApproved || sess.State == StateActive {
			out = append(out, copySession(sess))
		}
	}
	sortSessions(out)
	return out
}

func copySession(sess *Session) *Session {
	cp := *sess
	return &cp
}

func sortSessions(list []*Session) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].CreatedAt.Before(list[j-1].CreatedAt); j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}
