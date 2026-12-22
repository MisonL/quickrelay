package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const sessionCookieName = "qr_console_session"

// Argon2id login parameters. Each verification has a 32 MiB work area and at
// most two run in flight, so hash state is bounded at 64 MiB; that is not the
// process peak. With 20 concurrent login attempts the server process peaks
// around 150-190 MiB; the recommended minimum instance is therefore 256 MiB.
// 192 MiB works but leaves very little margin and should be stress-tested by
// the operator. A 128 MiB instance needs GOMEMLIMIT=64MiB (measured around
// 85 MiB). t=2 meets the OWASP Argon2id baseline; memory stays at 32 MiB and
// p=4 is kept to use the four hashing lanes the deployment already targets.
const (
	argon2MemoryKiB    = 32 * 1024
	argon2Time         = 2
	argon2Threads      = 4
	argon2KeyLen       = 32
	defaultMaxInflight = 2
)

// AuthConfig configures the administrator password, the console session
// cookie and the login failure budget.
type AuthConfig struct {
	Password   string
	SessionTTL time.Duration
	Secret     []byte
	Now        func() time.Time
	// TrustedProxyHeader enables reading the source address from this header
	// (for example "X-Forwarded-For") behind a trusted proxy. Empty means
	// forwarded headers are ignored.
	TrustedProxyHeader string
	// MaxSourceFailures is the per-source login failure budget (default 5).
	MaxSourceFailures int
	// MaxGlobalFailures is the global login failure budget (default 20).
	MaxGlobalFailures int
	// BackoffBase is the first lockout duration (default 2s). The global budget
	// doubles it once per failure beyond MaxGlobalFailures; a source doubles it
	// once per lockout it has already served, so a source that keeps failing
	// waits longer each round up to BackoffMax (default 5m).
	BackoffBase time.Duration
	BackoffMax  time.Duration
	// Verify overrides the Argon2id password check. Tests use it to hold a
	// verification open and observe the in-flight budget.
	Verify func(password string) bool
	// MaxInflight bounds concurrent password verifications (default 2). A
	// request beyond the bound is rejected without entering Argon2id.
	MaxInflight int
}

type authState struct {
	secret   []byte
	ttl      time.Duration
	now      func() time.Time
	guard    *loginGuard
	verify   func(string) bool
	inflight chan struct{}
	// secureCookie follows the scheme of the external URL: browsers never
	// send a Secure cookie back over http://, so a plain-HTTP LAN deployment
	// must leave the attribute off or every post-login request bounces to
	// /login.
	secureCookie bool
}

type sessionPayload struct {
	ExpiresAt int64 `json:"exp"`
}

type failState struct {
	// count is cumulative: it is never cleared by a lockout expiring, only by
	// a successful login, so the backoff can keep escalating.
	count int
	// window is the value of count at the start of the current attempt window.
	// Expiring a lockout moves window up to count, granting a fresh budget
	// without forgetting how often this source has already failed.
	window int
	// rounds counts lockouts this source has already served, and picks the
	// backoff step: base for the first lockout, doubling per extra round.
	rounds int
	until  time.Time
	// last is the time of the most recent failure from this source. It orders
	// eviction when the table is full and starts the idle window after which
	// an unlocked source is forgotten.
	last time.Time
}

// Bounds on the per-source failure table: without them a stream of one-off
// source addresses grows the map without limit (a memory DoS). maxGuardSources
// caps its size, evicting the least recently seen source when full, and a
// source whose lockout is over and that has not failed for guardIdle is
// reaped on the next attempt. Both mirror the relay's per-source auth failure
// table (maxAuthSources there).
const (
	maxGuardSources = 2048
	guardIdle       = time.Hour
)

type loginGuard struct {
	mu        sync.Mutex
	now       func() time.Time
	maxSource int
	maxGlobal int
	base      time.Duration
	maxWait   time.Duration
	source    map[string]*failState
	global    failState
}

func newLoginGuard(cfg AuthConfig) *loginGuard {
	maxSource := cfg.MaxSourceFailures
	if maxSource <= 0 {
		maxSource = 5
	}
	maxGlobal := cfg.MaxGlobalFailures
	if maxGlobal <= 0 {
		maxGlobal = 20
	}
	base := cfg.BackoffBase
	if base <= 0 {
		base = 2 * time.Second
	}
	maxWait := cfg.BackoffMax
	if maxWait <= 0 {
		maxWait = 5 * time.Minute
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &loginGuard{
		now:       now,
		maxSource: maxSource,
		maxGlobal: maxGlobal,
		base:      base,
		maxWait:   maxWait,
		source:    make(map[string]*failState),
	}
}

// allowed reports whether a login attempt may proceed.
func (g *loginGuard) allowed(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.global.until.After(now) {
		return false
	}
	g.pruneSourcesLocked(now)
	st := g.source[key]
	if st == nil {
		return true
	}
	if st.until.After(now) {
		return false
	}
	if st.count-st.window >= g.maxSource {
		// The lockout elapsed: open a fresh attempt window. count is kept so
		// the next lockout lands one backoff step higher, not back at base.
		st.window = st.count
		st.rounds++
		st.until = time.Time{}
	}
	return true
}

func (g *loginGuard) failure(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.pruneSourcesLocked(now)
	st := g.source[key]
	if st == nil {
		if len(g.source) >= maxGuardSources {
			g.evictOldestSourceLocked()
		}
		st = &failState{}
		g.source[key] = st
	}
	st.last = now
	st.count++
	if st.count-st.window >= g.maxSource {
		st.until = now.Add(g.backoff(st.rounds))
	}
	g.global.count++
	if g.global.count >= g.maxGlobal {
		g.global.until = now.Add(g.backoff(g.global.count - g.maxGlobal))
	}
}

func (g *loginGuard) success(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.source, key)
	g.global = failState{}
}

// pruneSourcesLocked forgets sources whose lockout has ended and that have
// not failed for guardIdle: an attempt stream that never succeeds still
// cannot pin old entries forever. A source still serving a lockout is kept
// even past the idle window so an active penalty is never forgotten early.
func (g *loginGuard) pruneSourcesLocked(now time.Time) {
	for key, st := range g.source {
		if now.Sub(st.last) < guardIdle || st.until.After(now) {
			continue
		}
		delete(g.source, key)
	}
}

// evictOldestSourceLocked drops the least recently seen source so a new one
// can be tracked. The caller holds g.mu and has already pruned idle entries.
//
// The selection carries an explicit found flag because the empty string is a
// legal source key: clientip.ClientIP falls back to r.RemoteAddr, and a
// request without one yields "". Using "" as the "nothing selected yet"
// marker would make that entry unevictable (the delete is skipped for it) and
// would let any other entry overwrite the selection, so the table could grow
// past maxGuardSources instead of making room.
func (g *loginGuard) evictOldestSourceLocked() {
	var oldestKey string
	var oldest time.Time
	found := false
	for key, st := range g.source {
		if !found || st.last.Before(oldest) {
			oldestKey, oldest = key, st.last
			found = true
		}
	}
	if found {
		delete(g.source, oldestKey)
	}
}

func (g *loginGuard) backoff(extra int) time.Duration {
	d := g.base
	for i := 0; i < extra && d < g.maxWait; i++ {
		d *= 2
	}
	if d > g.maxWait {
		d = g.maxWait
	}
	return d
}

func newAuthState(cfg AuthConfig) *authState {
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	secret := cfg.Secret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			panic(fmt.Sprintf("console: crypto/rand unavailable: %v", err))
		}
	}
	hash := hashPassword(cfg.Password)
	verify := cfg.Verify
	if verify == nil {
		verify = func(password string) bool { return verifyPassword(password, hash) }
	}
	maxInflight := cfg.MaxInflight
	if maxInflight <= 0 {
		maxInflight = defaultMaxInflight
	}
	return &authState{
		secret:   secret,
		ttl:      ttl,
		now:      now,
		guard:    newLoginGuard(cfg),
		verify:   verify,
		inflight: make(chan struct{}, maxInflight),
	}
}

// acquire reserves one in-flight verification slot. It never blocks: a full
// budget rejects the attempt before it reaches Argon2id.
func (a *authState) acquire() bool {
	select {
	case a.inflight <- struct{}{}:
		return true
	default:
		return false
	}
}

func (a *authState) release() { <-a.inflight }

// hashPassword derives an argon2id hash with a random salt.
func hashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(fmt.Sprintf("console: crypto/rand unavailable: %v", err))
	}
	key := argon2.IDKey([]byte(password), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argon2MemoryKiB, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

// verifyPassword checks password against an encoded argon2id hash. The
// encoded cost parameters must match the constants above: the server only
// creates in-memory hashes with them, and accepting a different m/t/p would
// silently reintroduce the memory or CPU cost this configuration bounds.
func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	if !argon2ParamsMatch(parts[3]) {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, argon2Time, argon2MemoryKiB, argon2Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// argon2ParamsMatch reports whether the encoded "m=...,t=...,p=..." field
// carries exactly the parameters this process hashes with.
func argon2ParamsMatch(field string) bool {
	var memory, iterations uint64
	var threads uint64
	for _, part := range strings.Split(field, ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return false
		}
		switch key {
		case "m":
			memory = n
		case "t":
			iterations = n
		case "p":
			threads = n
		default:
			return false
		}
	}
	return memory == argon2MemoryKiB && iterations == argon2Time && threads == argon2Threads
}

func (a *authState) sign(payload string) string {
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// secureCookieFor reports whether console cookies carry the Secure attribute
// for the given external URL. Only an explicit http scheme disables it (LAN
// deployments without a TLS edge); everything else, including unparsable
// input, stays secure so a misconfiguration cannot silently weaken the
// cookie. cmd/server rejects non-http(s) schemes at startup, so at runtime
// only the two branches are reachable.
func secureCookieFor(externalURL string) bool {
	u, err := url.Parse(strings.TrimSpace(externalURL))
	if err != nil {
		return true
	}
	return !strings.EqualFold(u.Scheme, "http")
}

// issueCookie signs an expiry-bearing payload and sets it as an
// HttpOnly+SameSite=Strict cookie. Secure is set only when the external URL
// is HTTPS; the other attributes do not depend on the scheme.
func (a *authState) issueCookie(w http.ResponseWriter, r *http.Request) {
	raw, _ := json.Marshal(sessionPayload{ExpiresAt: a.now().Add(a.ttl).Unix()})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    payload + "." + a.sign(payload),
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secureCookie,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(a.ttl / time.Second),
	})
}

// authenticated reports whether r carries a valid, unexpired console cookie.
func (a *authState) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	payload, sig, ok := strings.Cut(cookie.Value, ".")
	if !ok {
		return false
	}
	want := a.sign(payload)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var sp sessionPayload
	if err := json.Unmarshal(raw, &sp); err != nil {
		return false
	}
	return a.now().Unix() < sp.ExpiresAt
}

// sameOrigin enforces that a state-changing POST comes from the same origin.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := parseOrigin(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u, r.Host)
}

func parseOrigin(origin string) (string, error) {
	idx := strings.Index(origin, "://")
	if idx < 0 {
		return "", fmt.Errorf("console: malformed origin")
	}
	rest := origin[idx+3:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	if rest == "" {
		return "", fmt.Errorf("console: origin has no host")
	}
	return rest, nil
}
