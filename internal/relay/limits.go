package relay

import (
	"sync"
	"time"
)

// Resource bounds shared by the store and the WebSocket handler.
const (
	// DefaultMaxPendingSessions caps sessions waiting for approval.
	DefaultMaxPendingSessions = 100
	// DefaultHandshakeTimeout bounds host/agent registration handshakes.
	DefaultHandshakeTimeout = 30 * time.Second
	// DefaultRegisterBurst is the per-source registration bucket size.
	DefaultRegisterBurst = 5
	// DefaultRegisterRefill is the time to regain one registration token.
	DefaultRegisterRefill = 10 * time.Second
	// DefaultCodeTTL bounds how long a pending pairing code stays valid.
	DefaultCodeTTL = 10 * time.Minute
	// DefaultJanitorInterval is how often expired sessions are reaped.
	DefaultJanitorInterval = 100 * time.Millisecond
	// DefaultAuthBurst is the per-source agent authentication failure budget.
	DefaultAuthBurst = 10
	// DefaultAuthRefill is the time to regain one auth failure token.
	DefaultAuthRefill = time.Minute
	// DefaultMaxInflightHandshakes caps WebSocket upgrades that have not
	// completed their first authentication frame yet, per endpoint.
	DefaultMaxInflightHandshakes = 128
	// DefaultMaxHandshakesPerSource caps in-flight handshakes per source,
	// per endpoint: the host and agent entry points count separately so a
	// flood of half-open host upgrades cannot refuse agent connections.
	DefaultMaxHandshakesPerSource = 16
	// DefaultClosedRetention is how long closed sessions stay in memory for
	// the console's audit view before the janitor drops them.
	DefaultClosedRetention = 5 * time.Minute
	// DefaultLimiterIdle is how long an idle, full registration bucket is
	// kept before it is pruned.
	DefaultLimiterIdle = 10 * time.Minute
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is an injectable-clock token bucket keyed by source address.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	burst   float64
	refill  time.Duration
	now     func() time.Time
}

// NewLimiter builds a token bucket that starts full.
func NewLimiter(now func() time.Time, burst int, refill time.Duration) *Limiter {
	if now == nil {
		now = time.Now
	}
	if burst <= 0 {
		burst = 1
	}
	if refill <= 0 {
		refill = time.Minute
	}
	return &Limiter{
		buckets: make(map[string]*bucket),
		burst:   float64(burst),
		refill:  refill,
		now:     now,
	}
}

// Allow consumes one token for key and reports whether it was available.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last)
	if elapsed > 0 {
		b.tokens += float64(elapsed) / float64(l.refill)
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Reset forgets one key's bucket (used after a successful authentication).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

// Prune drops buckets that are full again and have been untouched for
// olderThan, bounding the per-source map under address scanning.
func (l *Limiter) Prune(olderThan time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for key, b := range l.buckets {
		elapsed := now.Sub(b.last)
		if elapsed < olderThan {
			continue
		}
		refilled := b.tokens + float64(elapsed)/float64(l.refill)
		if refilled >= l.burst {
			delete(l.buckets, key)
		}
	}
}

// size reports the number of tracked buckets. Used by tests.
func (l *Limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
