package relay

import (
	"crypto/subtle"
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

// closeReasonCodeExpired is the CloseReason of a pending session reaped
// because its pairing code expired. Approve reports such a session as
// ErrCodeExpired rather than a state conflict: the operator retrying approval
// needs to know the code is gone, not that the session already moved on.
const closeReasonCodeExpired = "code-expired"

// Sentinel errors returned by the store.
var (
	ErrSessionNotFound = errors.New("relay: session not found")
	ErrCodeMismatch    = errors.New("relay: pairing code mismatch")
	ErrInvalidState    = errors.New("relay: session is not in the required state")
	ErrTokenInvalid    = errors.New("relay: token invalid")
	ErrTokenUsed       = errors.New("relay: token already used")
	ErrTokenExpired    = errors.New("relay: token expired")
	ErrRateLimited     = errors.New("relay: registration rate limited")
	ErrPendingFull     = errors.New("relay: too many pending sessions")
	// ErrTooManyPending is kept as an alias for earlier callers.
	ErrTooManyPending = ErrPendingFull
	ErrCodeExpired    = errors.New("relay: pairing code expired")
)

// HostInfo is what a host reports about itself on registration. The host
// public key binds the session to the temporary SSH host key.
type HostInfo struct {
	Hostname   string
	OS         string
	Arch       string
	Version    string
	HostPubkey string
	RemoteIP   string
}

// Session is the server-side record of one pairing session.
type Session struct {
	ID            string
	Code          string
	Hostname      string
	OS            string
	Arch          string
	Version       string
	HostPubkey    string
	AgentPubkey   string
	RemoteIP      string
	State         SessionState
	CreatedAt     time.Time
	CodeExpiresAt time.Time
	ApprovedAt    time.Time
	Deadline      time.Time
	ClosedAt      time.Time
	CloseReason   string
}

// Config holds store timings, the external base URL and resource bounds.
type Config struct {
	SessionTTL  time.Duration
	TokenTTL    time.Duration
	ExternalURL string
	// Now is the clock used for expiry checks and the rate limiter; nil
	// means time.Now.
	Now func() time.Time
	// OnSessionEvent is called for "registered", "approved" and "closed".
	// Calls for one session run on that session's own chain in event order;
	// registered/approved may run in the background while closed is synchronous.
	OnSessionEvent func(Session, string)
	// MaxPending caps sessions waiting for approval.
	MaxPending int
	// RegisterBurst and RegisterRefill configure the per-source token bucket.
	RegisterBurst  int
	RegisterRefill time.Duration
	// CodeTTL bounds how long a pending pairing code stays valid.
	CodeTTL time.Duration
	// JanitorInterval is how often approved sessions are checked against
	// their deadline; zero selects DefaultJanitorInterval. Pending sessions
	// are additionally reaped lazily by Register and Pending.
	JanitorInterval time.Duration
	// ClosedRetention is how long closed sessions remain visible to the
	// console before they are dropped; zero selects DefaultClosedRetention.
	ClosedRetention time.Duration
}

type tokenEntry struct {
	sessionID string
	expiresAt time.Time
	used      bool
}

// Store keeps sessions and one-time tokens in memory. All exported methods
// are safe for concurrent use.
type Store struct {
	mu         sync.Mutex
	cfg        Config
	sessions   map[string]*Session
	codes      map[string]string
	tokens     map[string]*tokenEntry
	sessToken  map[string]string
	stop       chan struct{}
	hostLive   map[string]bool
	now        func() time.Time
	limiter    *Limiter
	closeSub   []func(id, reason string)
	janitorFns []func(time.Time)
	// closeDrain lets shutdown wait for close subscribers (teardown and its
	// audit settlement) without racing concurrent Close calls.
	closeDrain *closeDrain
	// eventTails holds, per session, the channel closed when the session's
	// most recent event callback returned. A new event waits for the tail
	// before running, so the callbacks of one session run in event order.
	eventTails map[string]chan struct{}
}

// reserveEventLocked reserves the session's next event slot. The caller holds
// s.mu, so slots are handed out in state-change order: the registered,
// approved and closed callbacks of one session run in that order, each
// waiting for its predecessor. Without it, the background registered/approved
// callbacks can land after the synchronous close record, and the audit file
// shows a closed session as approved. It returns the channel to wait for
// (nil for the session's first event) and the channel closed when this
// event's callback returned.
func (s *Store) reserveEventLocked(id string) (prev, done chan struct{}) {
	prev = s.eventTails[id]
	done = make(chan struct{})
	s.eventTails[id] = done
	return prev, done
}

// runEvent waits for the session's previous event callback, runs cb, and
// then releases the next event in the chain.
func (s *Store) runEvent(id string, prev, done chan struct{}, cb func()) {
	if prev != nil {
		<-prev
	}
	defer s.releaseEvent(id, done)
	cb()
}

// releaseEvent marks one event callback done and drops the session's tail
// once nothing is queued behind it, so the map does not keep an entry for
// every session the store has ever seen.
func (s *Store) releaseEvent(id string, done chan struct{}) {
	close(done)
	s.mu.Lock()
	if s.eventTails[id] == done {
		delete(s.eventTails, id)
	}
	s.mu.Unlock()
}

// closeDrain tracks close subscribers. wait seals the drain: while it waits
// for the active count to reach zero, no new subscriber can be spawned
// asynchronously; a subscriber requested after the seal runs inline in its
// Close caller (never dropped). Slots are reserved before the seal decision
// and released only when the subscriber returns, so "wait returned" means no
// subscriber of any Close that began before it is still running, and none can
// be spawned asynchronously afterwards.
type closeDrain struct {
	mu     sync.Mutex
	cond   *sync.Cond
	active int
	sealed bool
}

func newCloseDrain() *closeDrain {
	d := &closeDrain{}
	d.cond = sync.NewCond(&d.mu)
	return d
}

// begin reserves a subscriber slot for one Close call: the caller runs the
// subscriber asynchronously when it returns true, inline when it returns
// false (the drain is sealed). Either way the slot stays active until done,
// so a Close that started before wait sealed the drain is always waited for.
func (d *closeDrain) begin() bool {
	d.mu.Lock()
	d.active++
	async := !d.sealed
	d.mu.Unlock()
	return async
}

func (d *closeDrain) done() {
	d.mu.Lock()
	d.active--
	if d.active == 0 {
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

// wait seals the drain and blocks until every reserved subscriber finished.
func (d *closeDrain) wait() {
	d.mu.Lock()
	d.sealed = true
	for d.active > 0 {
		d.cond.Wait()
	}
	d.mu.Unlock()
}

// NewStore creates a store and starts per-session TTL timers when a session
// is approved. Call Stop when the store is no longer needed.
func NewStore(cfg Config) *Store {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = DefaultMaxPendingSessions
	}
	if cfg.RegisterBurst <= 0 {
		cfg.RegisterBurst = DefaultRegisterBurst
	}
	if cfg.RegisterRefill <= 0 {
		cfg.RegisterRefill = DefaultRegisterRefill
	}
	if cfg.CodeTTL <= 0 {
		cfg.CodeTTL = DefaultCodeTTL
	}
	if cfg.ClosedRetention <= 0 {
		cfg.ClosedRetention = DefaultClosedRetention
	}
	st := &Store{
		cfg:        cfg,
		sessions:   make(map[string]*Session),
		codes:      make(map[string]string),
		tokens:     make(map[string]*tokenEntry),
		sessToken:  make(map[string]string),
		stop:       make(chan struct{}),
		hostLive:   make(map[string]bool),
		now:        now,
		limiter:    NewLimiter(now, cfg.RegisterBurst, cfg.RegisterRefill),
		closeDrain: newCloseDrain(),
		eventTails: make(map[string]chan struct{}),
	}
	go st.janitor(cfg.JanitorInterval)
	return st
}

// ExternalURL returns the configured public base URL used in remote links.
func (s *Store) ExternalURL() string {
	return s.cfg.ExternalURL
}

// ClosedRetention returns the configured window during which closed sessions
// stay visible. The console audit view uses the same value for its memory
// reclamation so both sides drop a session at the same time.
func (s *Store) ClosedRetention() time.Duration {
	return s.cfg.ClosedRetention
}

// LinkTTL returns the effective lifetime of a one-time remote link issued
// now: the token TTL capped by the session TTL, because a token never outlives
// its session (Approve and IssueNewLink use earliest(now+TokenTTL, deadline)).
// The console renders this instead of the raw TokenTTL.
func (s *Store) LinkTTL() time.Duration {
	tokenTTL := s.cfg.TokenTTL
	if tokenTTL <= 0 {
		return tokenTTL
	}
	sessionTTL := s.cfg.SessionTTL
	if sessionTTL <= 0 {
		return 0
	}
	if sessionTTL < tokenTTL {
		return sessionTTL
	}
	return tokenTTL
}

// Stop ends the expiry janitor. The store remains readable.
func (s *Store) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
}

// janitor closes pending sessions whose pairing code expired and approved or
// active sessions whose deadline has passed. It uses the injected clock so
// tests can advance time deterministically.
func (s *Store) janitor(interval time.Duration) {
	if interval <= 0 {
		interval = DefaultJanitorInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
		}
		now := s.now()
		type expiry struct {
			id     string
			reason string
		}
		var due []expiry
		s.mu.Lock()
		s.reapClosedLocked(now)
		s.mu.Unlock()
		s.limiter.Prune(DefaultLimiterIdle)
		s.runJanitors(now)
		s.mu.Lock()
		for id, sess := range s.sessions {
			switch sess.State {
			case StatePending:
				if !sess.CodeExpiresAt.IsZero() && !now.Before(sess.CodeExpiresAt) {
					due = append(due, expiry{id, closeReasonCodeExpired})
				}
			case StateApproved, StateActive:
				if !sess.Deadline.IsZero() && !now.Before(sess.Deadline) {
					due = append(due, expiry{id, "ttl"})
				}
			}
		}
		s.mu.Unlock()
		for _, e := range due {
			_ = s.Close(e.id, e.reason)
		}
	}
}

// reapClosedLocked drops closed sessions past the retention window and
// revokes any tokens that still point at them. The caller holds the lock.
func (s *Store) reapClosedLocked(now time.Time) {
	retention := s.cfg.ClosedRetention
	for id, sess := range s.sessions {
		if sess.State != StateClosed {
			continue
		}
		if sess.ClosedAt.IsZero() || now.Sub(sess.ClosedAt) < retention {
			continue
		}
		delete(s.sessions, id)
		s.releaseCodeLocked(sess)
		delete(s.hostLive, id)
		if tok, ok := s.sessToken[id]; ok {
			delete(s.tokens, tok)
			delete(s.sessToken, id)
		}
	}
}

// releaseCodeLocked frees a session's pairing-code reservation only when the
// code table still points at this session. A pending session releases its
// code when it expires, and the same code can be handed to a new session
// while the closed one is retained for the console; deleting by code alone
// would then drop the new session's reservation and let a third session reuse
// a code that is still live.
func (s *Store) releaseCodeLocked(sess *Session) {
	if s.codes[sess.Code] == sess.ID {
		delete(s.codes, sess.Code)
	}
}

// reapNow runs one expiry/retention sweep on the injected clock. Tests use
// it to advance time deterministically instead of waiting for the ticker.
func (s *Store) reapNow() {
	now := s.now()
	s.mu.Lock()
	s.reapClosedLocked(now)
	expired := s.expirePendingLocked(now)
	var due []string
	for id, sess := range s.sessions {
		if (sess.State == StateApproved || sess.State == StateActive) && !sess.Deadline.IsZero() && !now.Before(sess.Deadline) {
			due = append(due, id)
		}
	}
	s.mu.Unlock()
	s.limiter.Prune(DefaultLimiterIdle)
	s.runJanitors(now)
	s.notifyClosed(expired)
	for _, id := range due {
		_ = s.Close(id, "ttl")
	}
}

// AddJanitor registers a callback run on every janitor tick with the store's
// injected clock. The handler uses it to reclaim per-source auth state even
// when no requests are arriving.
func (s *Store) AddJanitor(fn func(now time.Time)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.janitorFns = append(s.janitorFns, fn)
	s.mu.Unlock()
}

func (s *Store) runJanitors(now time.Time) {
	s.mu.Lock()
	fns := append([]func(time.Time){}, s.janitorFns...)
	s.mu.Unlock()
	for _, fn := range fns {
		fn(now)
	}
}

// SubscribeClose registers a callback invoked asynchronously after a session
// closes. The WebSocket handler uses it to tear down peer connections.
func (s *Store) SubscribeClose(fn func(id, reason string)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.closeSub = append(s.closeSub, fn)
	s.mu.Unlock()
}

// Register creates a new pending session with a fresh pairing code. It
// applies the per-source registration bucket and the pending-session cap.
func (s *Store) Register(info HostInfo) (*Session, error) {
	s.mu.Lock()
	now := s.now()
	expired := s.expirePendingLocked(now)
	pending := 0
	for _, sess := range s.sessions {
		if sess.State == StatePending {
			pending++
		}
	}
	if pending >= s.cfg.MaxPending {
		s.mu.Unlock()
		s.notifyClosed(expired)
		return nil, ErrPendingFull
	}
	if !s.limiter.Allow(info.RemoteIP) {
		s.mu.Unlock()
		s.notifyClosed(expired)
		return nil, ErrRateLimited
	}

	// The display fields are cleaned here as well as at the hello ingress, so
	// every caller that reaches the store yields a value the console approval
	// list, the reissue page and the audit record can render safely. The
	// cleanup is idempotent, so an already-clean hello value is unchanged.
	sess := &Session{
		ID:            newSessionID(),
		Hostname:      SanitizeDisplayText(info.Hostname),
		OS:            SanitizeDisplayText(info.OS),
		Arch:          SanitizeDisplayText(info.Arch),
		Version:       SanitizeDisplayText(info.Version),
		HostPubkey:    info.HostPubkey,
		RemoteIP:      info.RemoteIP,
		State:         StatePending,
		CreatedAt:     now,
		CodeExpiresAt: now.Add(s.cfg.CodeTTL),
	}
	for s.codes[sess.Code] != "" || sess.Code == "" {
		sess.Code = newPairingCode()
	}
	s.sessions[sess.ID] = sess
	s.codes[sess.Code] = sess.ID
	cp := copySession(sess)
	cb := s.cfg.OnSessionEvent
	cbAsync := false
	var evPrev, evDone chan struct{}
	if cb != nil {
		// Reserve a drain slot under the store lock, like Close and lazy
		// expiry: a concurrent WaitCloseSubscribers must wait for this event
		// too, so the registered record cannot outlive the audit file.
		cbAsync = s.closeDrain.begin()
		evPrev, evDone = s.reserveEventLocked(sess.ID)
	}
	s.mu.Unlock()
	s.notifyClosed(expired)
	if cb != nil {
		if cbAsync {
			go func() {
				defer s.closeDrain.done()
				s.runEvent(cp.ID, evPrev, evDone, func() { cb(*cp, "registered") })
			}()
		} else {
			s.runEvent(cp.ID, evPrev, evDone, func() { cb(*cp, "registered") })
			s.closeDrain.done()
		}
	}
	return cp, nil
}

// pendingClose is one lazily expired pending session plus the close
// notifications owed for it: the session-event callback and every close
// subscriber, each with a closeDrain slot reserved while the store lock was
// held (the same way Close reserves them). Reserving at expiry time keeps a
// concurrent WaitCloseSubscribers from sealing the drain and returning before
// this session's teardown and its unknown-record settlement ran.
type pendingClose struct {
	sess     Session
	subs     []func(id, reason string)
	cbAsync  bool
	subAsync []bool
	// evPrev and evDone are the session's event chain slots for the close
	// record, reserved while the store lock was held.
	evPrev chan struct{}
	evDone chan struct{}
}

// reserveCloseLocked snapshots the close subscribers and reserves one drain
// slot per notification for a session that just closed. The caller holds the
// store lock so a concurrent WaitCloseSubscribers cannot seal the drain and
// return before these notifications ran.
func (s *Store) reserveCloseLocked(sess Session) pendingClose {
	pc := pendingClose{sess: sess}
	if s.cfg.OnSessionEvent != nil {
		pc.cbAsync = s.closeDrain.begin()
		pc.evPrev, pc.evDone = s.reserveEventLocked(sess.ID)
	}
	pc.subs = append([]func(string, string){}, s.closeSub...)
	pc.subAsync = make([]bool, len(pc.subs))
	for i := range pc.subs {
		pc.subAsync[i] = s.closeDrain.begin()
	}
	return pc
}

// expirePendingLocked closes pending sessions whose pairing code expired so
// they neither count against the pending cap nor appear in listings. The
// caller emits the returned records after releasing the lock.
func (s *Store) expirePendingLocked(now time.Time) []pendingClose {
	var expired []pendingClose
	for id, sess := range s.sessions {
		if sess.State != StatePending {
			continue
		}
		if sess.CodeExpiresAt.IsZero() || now.Before(sess.CodeExpiresAt) {
			continue
		}
		sess.State = StateClosed
		sess.ClosedAt = now
		sess.CloseReason = closeReasonCodeExpired
		s.releaseCodeLocked(sess)
		delete(s.hostLive, id)
		expired = append(expired, s.reserveCloseLocked(*copySession(sess)))
	}
	return expired
}

// notifyClosed emits close events and close subscribers for lazily reaped
// sessions. The drain slots were reserved under the store lock at expiry time
// (see reserveCloseLocked); when the drain is sealed the notifications run
// inline here so they cannot outlive the caller, and otherwise they run
// asynchronously and WaitCloseSubscribers waits for them. It must be called
// without the store lock held.
func (s *Store) notifyClosed(list []pendingClose) {
	if len(list) == 0 {
		return
	}
	cb := s.cfg.OnSessionEvent
	for _, pc := range list {
		cp := pc.sess
		if cb != nil {
			if pc.cbAsync {
				go func() {
					defer s.closeDrain.done()
					s.runEvent(cp.ID, pc.evPrev, pc.evDone, func() { cb(cp, "closed") })
				}()
			} else {
				s.runEvent(cp.ID, pc.evPrev, pc.evDone, func() { cb(cp, "closed") })
				s.closeDrain.done()
			}
		}
		for i, fn := range pc.subs {
			fn := fn
			if pc.subAsync[i] {
				go func() {
					defer s.closeDrain.done()
					fn(cp.ID, closeReasonCodeExpired)
				}()
				continue
			}
			fn(cp.ID, closeReasonCodeExpired)
			s.closeDrain.done()
		}
	}
}

// Approve validates the pairing code entered by the operator, moves the
// session to approved and issues a one-time link token. The session TTL
// starts at the approval instant.
func (s *Store) Approve(id, code string) (string, error) {
	s.mu.Lock()

	sess, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return "", ErrSessionNotFound
	}
	if sess.State != StatePending {
		// An expired pending session that the janitor or a listing already
		// reaped is reported as an expired code, not as a state conflict:
		// the operator's retry must not read as "already approved or closed".
		if sess.State == StateClosed && sess.CloseReason == closeReasonCodeExpired {
			s.mu.Unlock()
			return "", ErrCodeExpired
		}
		s.mu.Unlock()
		return "", ErrInvalidState
	}
	if !sess.CodeExpiresAt.IsZero() && !s.now().Before(sess.CodeExpiresAt) {
		s.mu.Unlock()
		return "", ErrCodeExpired
	}
	if subtle.ConstantTimeCompare([]byte(sess.Code), []byte(code)) != 1 {
		s.mu.Unlock()
		return "", ErrCodeMismatch
	}
	token, err := newToken()
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	now := s.now()
	sess.State = StateApproved
	sess.ApprovedAt = now
	sess.Deadline = now.Add(s.cfg.SessionTTL)
	s.tokens[token] = &tokenEntry{sessionID: id, expiresAt: earliest(now.Add(s.cfg.TokenTTL), sess.Deadline)}
	s.sessToken[id] = token
	cp := copySession(sess)
	cb := s.cfg.OnSessionEvent
	cbAsync := false
	var evPrev, evDone chan struct{}
	if cb != nil {
		// Same drain reservation as Register and Close: the approved record
		// is part of shutdown's audit settlement.
		cbAsync = s.closeDrain.begin()
		evPrev, evDone = s.reserveEventLocked(id)
	}
	s.mu.Unlock()
	if cb != nil {
		if cbAsync {
			go func() {
				defer s.closeDrain.done()
				s.runEvent(id, evPrev, evDone, func() { cb(*cp, "approved") })
			}()
		} else {
			s.runEvent(id, evPrev, evDone, func() { cb(*cp, "approved") })
			s.closeDrain.done()
		}
	}
	return token, nil
}

// IssueNewLink revokes the current link token of an approved session and
// issues a fresh one atomically. Active sessions cannot be re-issued.
func (s *Store) IssueNewLink(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.reissueErrLocked(id); err != nil {
		return "", err
	}
	sess := s.sessions[id]
	now := s.now()
	if old, ok := s.sessToken[id]; ok {
		delete(s.tokens, old)
		delete(s.sessToken, id)
	}
	token, err := newToken()
	if err != nil {
		return "", err
	}
	s.tokens[token] = &tokenEntry{sessionID: id, expiresAt: earliest(now.Add(s.cfg.TokenTTL), sess.Deadline)}
	s.sessToken[id] = token
	return token, nil
}

// ReissueCheck reports whether id can be reissued right now without changing
// the session or its token. The console calls it before rendering the
// confirmation step so the operator does not confirm an action that cannot
// succeed.
func (s *Store) ReissueCheck(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reissueErrLocked(id)
}

// reissueErrLocked is the shared admission check for IssueNewLink and
// ReissueCheck. The caller must hold s.mu.
func (s *Store) reissueErrLocked(id string) error {
	sess, ok := s.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if sess.State != StateApproved {
		return ErrInvalidState
	}
	if !sess.Deadline.IsZero() && !s.now().Before(sess.Deadline) {
		return ErrInvalidState
	}
	if !s.hostLive[id] {
		return ErrInvalidState
	}
	return nil
}

// ConsumeToken atomically redeems a one-time token, binds the agent public
// key and activates the session. It requires an approved session whose host
// connection is live; a replayed or forged token, a closed session or a
// different key all fail without consuming the token.
func (s *Store) ConsumeToken(token, agentPubkey string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.tokens[token]
	if !ok {
		return nil, ErrTokenInvalid
	}
	now := s.now()
	if !now.Before(entry.expiresAt) {
		return nil, ErrTokenExpired
	}
	if entry.used {
		return nil, ErrTokenUsed
	}
	sess, ok := s.sessions[entry.sessionID]
	if !ok {
		return nil, ErrTokenInvalid
	}
	if !sess.Deadline.IsZero() && !now.Before(sess.Deadline) {
		return nil, ErrTokenExpired
	}
	if sess.State != StateApproved || !s.hostLive[sess.ID] {
		return nil, ErrInvalidState
	}
	if sess.AgentPubkey != "" && sess.AgentPubkey != agentPubkey {
		return nil, ErrInvalidState
	}
	sess.AgentPubkey = agentPubkey
	sess.State = StateActive
	entry.used = true
	return copySession(sess), nil
}

// SetHostConnected records whether the host WebSocket is currently attached.
func (s *Store) SetHostConnected(id string, connected bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return ErrSessionNotFound
	}
	s.hostLive[id] = connected
	return nil
}

// Close terminates a session, revokes its link token, stops the TTL timer and
// notifies close subscribers. Closing an already closed session is a no-op.
func (s *Store) Close(id, reason string) error {
	s.mu.Lock()
	sess, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return ErrSessionNotFound
	}
	if sess.State == StateClosed {
		s.mu.Unlock()
		return nil
	}
	sess.State = StateClosed
	sess.ClosedAt = s.now()
	sess.CloseReason = reason
	if tok, ok := s.sessToken[id]; ok {
		delete(s.tokens, tok)
		delete(s.sessToken, id)
	}
	s.releaseCodeLocked(sess)
	delete(s.hostLive, id)
	cp := copySession(sess)
	cb := s.cfg.OnSessionEvent
	subs := append([]func(string, string){}, s.closeSub...)
	// Reserve a drain slot for every notification while the session state
	// change is still under the store lock. A concurrent WaitCloseSubscribers
	// that seals the drain after this point must count this Close even though
	// it is still stuck in the synchronous OnSessionEvent below, so its
	// teardown cannot land after the audit file closes.
	var evPrev, evDone chan struct{}
	if cb != nil {
		s.closeDrain.begin()
		evPrev, evDone = s.reserveEventLocked(id)
	}
	async := make([]bool, len(subs))
	for i := range subs {
		async[i] = s.closeDrain.begin()
	}
	s.mu.Unlock()

	if cb != nil {
		// Synchronous: the durable close record is part of the close, so a
		// shutdown that closes sessions before closing the audit file cannot
		// lose the reason to scheduling. The slot reserved above stays active
		// until the record is written. Waiting on the session's event chain
		// keeps this record behind any registered/approved callback still in
		// flight for the same session.
		s.runEvent(id, evPrev, evDone, func() { cb(*cp, "closed") })
		s.closeDrain.done()
	}
	for i, fn := range subs {
		if async[i] {
			go func(fn func(string, string)) {
				defer s.closeDrain.done()
				fn(id, reason)
			}(fn)
			continue
		}
		// The shutdown drain is sealed: run teardown inline so it is never
		// dropped and this Close does not return before it finishes.
		fn(id, reason)
		s.closeDrain.done()
	}
	return nil
}

// WaitCloseSubscribers seals the subscriber drain and blocks until every
// subscriber spawned by Close has returned. The shutdown path uses it so a
// teardown's unknown records are durable before the audit file is closed.
// After it returns, later Close calls run their subscribers inline.
func (s *Store) WaitCloseSubscribers() {
	s.closeDrain.wait()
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

// Pending lists sessions waiting for approval. Expired pairing codes are
// reaped first so they never appear in the list.
func (s *Store) Pending() []*Session {
	now := s.now()
	s.mu.Lock()
	expired := s.expirePendingLocked(now)
	var out []*Session
	for _, sess := range s.sessions {
		if sess.State == StatePending {
			out = append(out, copySession(sess))
		}
	}
	s.mu.Unlock()
	s.notifyClosed(expired)
	sortSessions(out)
	return out
}

// Approved lists approved sessions that have not yet been consumed by an
// agent; their links can still be re-issued.
func (s *Store) Approved() []*Session {
	return s.byState(StateApproved)
}

// Active lists sessions with an attached agent.
func (s *Store) Active() []*Session {
	return s.byState(StateActive)
}

func (s *Store) byState(state SessionState) []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Session
	for _, sess := range s.sessions {
		if sess.State == state {
			out = append(out, copySession(sess))
		}
	}
	sortSessions(out)
	return out
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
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
