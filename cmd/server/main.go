// Command server is the relay plus web console: one process serving the
// matchmaking WebSocket endpoints, the console and the download page. TLS is
// terminated by the edge (nginx, Caddy, Cloudflare or a PaaS router).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/relay"
)

func main() {
	defaultPort := 8080
	if raw := os.Getenv("PORT"); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil {
			defaultPort = p
		}
	}
	port := flag.Int("port", defaultPort, "plain HTTP/WS listen port (TLS is terminated by the edge)")
	externalURL := flag.String("external-url", os.Getenv("QUICKRELAY_EXTERNAL_URL"), "public base URL used in remote links, e.g. https://relay.example.com")
	// The administrator password is env-only: a flag would put it in the
	// process command line, where every local user can read it with ps.
	adminPassword := os.Getenv("ADMIN_PASSWORD")
	downloadsDir := flag.String("downloads-dir", os.Getenv("QUICKRELAY_DOWNLOADS_DIR"), "directory with host/agent binaries served by the download page")
	dataDir := flag.String("data-dir", envOr("QUICKRELAY_DATA_DIR", "data"), "directory for the persisted audit log")
	sessionTTL := flag.Duration("session-ttl", 30*time.Minute, "session lifetime before automatic teardown")
	tokenTTL := flag.Duration("token-ttl", 5*time.Minute, "one-time remote link token lifetime")
	codeTTL := flag.Duration("code-ttl", 10*time.Minute, "pairing-code validity before a pending session expires")
	// The trusted header keeps its plain environment default: an empty value
	// there means "do not trust any forwarded header", which must stay
	// distinguishable from "unset".
	trustedProxy := flag.String("trusted-proxy-header", os.Getenv("QUICKRELAY_TRUSTED_PROXY_HEADER"), "optional header carrying the real client IP behind a trusted proxy; empty ignores forwarded headers")
	handshakeTimeout := flag.Duration("handshake-timeout", relay.DefaultHandshakeTimeout, "first-frame handshake timeout for host/agent registrations (QUICKRELAY_HANDSHAKE_TIMEOUT)")
	maxInflightHandshakes := flag.Int("max-inflight-handshakes", relay.DefaultMaxInflightHandshakes, "global cap on upgrades awaiting their first frame, counted per endpoint (QUICKRELAY_MAX_INFLIGHT_HANDSHAKES)")
	maxHandshakesPerSource := flag.Int("max-handshakes-per-source", relay.DefaultMaxHandshakesPerSource, "per-source cap on upgrades awaiting their first frame, counted per endpoint (QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE)")
	registerBurst := flag.Int("register-burst", relay.DefaultRegisterBurst, "per-source registration token bucket size (QUICKRELAY_REGISTER_BURST)")
	registerRefill := flag.Duration("register-refill", relay.DefaultRegisterRefill, "time to regain one registration token (QUICKRELAY_REGISTER_REFILL)")
	maxPending := flag.Int("max-pending", relay.DefaultMaxPendingSessions, "cap on sessions waiting for approval (QUICKRELAY_MAX_PENDING)")
	maxAuthFailures := flag.Int("max-auth-failures", relay.DefaultAuthBurst, "per-source agent authentication failures allowed per minute (QUICKRELAY_MAX_AUTH_FAILURES)")
	flag.Parse()

	// An explicitly given flag wins outright: its environment variable is not
	// even parsed, so a stale malformed variable cannot block a valid command
	// line. Otherwise env applies, then the flag default (the documented
	// value).
	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	limits, err := resolveLimits(serverLimits{
		handshakeTimeout:       *handshakeTimeout,
		maxInflightHandshakes:  *maxInflightHandshakes,
		maxHandshakesPerSource: *maxHandshakesPerSource,
		registerBurst:          *registerBurst,
		registerRefill:         *registerRefill,
		maxPending:             *maxPending,
		maxAuthFailures:        *maxAuthFailures,
	}, explicit, os.Getenv)
	if err != nil {
		fatal("server: " + err.Error())
	}
	if err := limits.validate(); err != nil {
		fatal("server: " + err.Error())
	}

	if *externalURL == "" {
		fatal("server: --external-url or QUICKRELAY_EXTERNAL_URL is required")
	}
	if err := validateExternalURL(*externalURL); err != nil {
		fatal("server: invalid --external-url: " + err.Error())
	}
	if adminPassword == "" {
		fatal("server: ADMIN_PASSWORD is required")
	}
	if err := prepareDataDir(*dataDir); err != nil {
		fatal("server: " + err.Error())
	}

	logger := startupLogger(*trustedProxy, os.Stdout)
	audit, err := console.OpenAuditLog(filepath.Join(*dataDir, "audit.jsonl"), nil)
	if err != nil {
		fatal("server: " + err.Error())
	}
	st := relay.NewStore(newRelayConfig(*sessionTTL, *tokenTTL, *codeTTL,
		strings.TrimRight(*externalURL, "/"), limits, audit.OnSessionEvent))
	audit.SetStore(st)
	// The store's janitor also drives the audit retention sweep, so per-session
	// command and transfer tables stop growing with closed sessions.
	st.AddJanitor(audit.Reclaim)
	defer st.Stop()
	defer audit.Close()

	wsHandler := relay.NewHandlerConfig(st, handlerConfig(audit, *trustedProxy, limits))
	webConsole := console.NewMux(st, audit, console.AuthConfig{
		Password:           adminPassword,
		TrustedProxyHeader: *trustedProxy,
	})
	webConsole.SetEventSink(audit)
	webConsole.SetLogger(logger)
	if *downloadsDir != "" {
		if err := webConsole.EnableDownloads(*downloadsDir); err != nil {
			fatal("server: scan downloads directory: " + err.Error())
		}
	}

	root := newRootHandler(wsHandler, webConsole)

	server := newHTTPServer(net.JoinHostPort("", strconv.Itoa(*port)), root)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Printf("listening on :%d external URL %s", *port, *externalURL)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Printf("http server error: %v", err)
			stop()
		}
	}()

	<-ctx.Done()
	shutdown(context.Background(), server, st, "relay-shutdown")
}

// shutdown settles live sessions before the HTTP server stops: every open
// session is closed with the shutdown reason, which makes the relay record
// unfinished commands and transfers as unknown and closes both peers. Without
// this, a SIGTERM would leave "running" records for the next process to guess
// about. The store stays readable until Stop.
func shutdown(ctx context.Context, server *http.Server, st *relay.Store, reason string) {
	// First sweep: closing peers first lets Shutdown finish instead of
	// waiting out its deadline on long-lived WebSocket handlers. This is
	// where the peer-close budget is spent, and the 5s deadline below does
	// not cover it: each session's teardown closes host and agent
	// concurrently, and each peer close allows 2s for the close frame plus
	// Dispatch.Close's 2s reader and 2s writer waits (about 6s). The sweep
	// also waits for the store's asynchronous teardown subscribers, so their
	// unknown records are durable before the audit file is closed by main.
	closeSessions(st, reason)
	// Stop the janitor before the final sweep: a lazily reaped session would
	// otherwise spawn a close subscriber after the last wait.
	st.Stop()
	// The 5s deadline bounds only the HTTP server's wait for handler
	// goroutines. Every known peer is already closed, so a handler only needs
	// to notice the closed stream; it does not cover either sweep.
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
	// A host may have re-registered between the first sweep and the listener
	// closing; sweep again so nothing is left running for the next process.
	// Its teardown gets the same peer-close budget as the first sweep, again
	// outside the 5s deadline.
	closeSessions(st, reason)
}

// closeSessions closes every session that is not already closed and waits for
// each close's teardown to finish. Closing is idempotent, so already-closed
// sessions are skipped but harmless.
func closeSessions(st *relay.Store, reason string) {
	for _, sess := range st.All() {
		if sess.State == relay.StateClosed {
			continue
		}
		_ = st.Close(sess.ID, reason)
	}
	st.WaitCloseSubscribers()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// serverLimits are the abuse limits that used to be compile-time constants.
// Each one has a flag and an environment variable; the flag default is read
// from the environment so an explicit flag still wins.
type serverLimits struct {
	handshakeTimeout       time.Duration
	maxInflightHandshakes  int
	maxHandshakesPerSource int
	registerBurst          int
	registerRefill         time.Duration
	maxPending             int
	maxAuthFailures        int
}

// defaultLimits reads the documented environment overrides on top of the
// documented defaults. Main resolves flags first through resolveLimits; this
// helper keeps the env/default half of the precedence in one testable place.
func defaultLimits(getenv func(string) string) (serverLimits, error) {
	return resolveLimits(serverLimits{
		handshakeTimeout:       relay.DefaultHandshakeTimeout,
		maxInflightHandshakes:  relay.DefaultMaxInflightHandshakes,
		maxHandshakesPerSource: relay.DefaultMaxHandshakesPerSource,
		registerBurst:          relay.DefaultRegisterBurst,
		registerRefill:         relay.DefaultRegisterRefill,
		maxPending:             relay.DefaultMaxPendingSessions,
		maxAuthFailures:        relay.DefaultAuthBurst,
	}, nil, getenv)
}

// resolveLimits applies the configuration precedence: an explicitly given flag
// wins outright (its environment variable is not parsed at all, so a stale
// malformed variable cannot block an otherwise valid command line); a flag
// left at its default takes the environment value, and an unset variable
// keeps the flag default (the documented value).
func resolveLimits(flagValues serverLimits, explicit map[string]bool, getenv func(string) string) (serverLimits, error) {
	out := flagValues
	var err error
	if !explicit["handshake-timeout"] {
		if out.handshakeTimeout, err = envDuration(getenv, "QUICKRELAY_HANDSHAKE_TIMEOUT", out.handshakeTimeout); err != nil {
			return out, err
		}
	}
	if !explicit["max-inflight-handshakes"] {
		if out.maxInflightHandshakes, err = envInt(getenv, "QUICKRELAY_MAX_INFLIGHT_HANDSHAKES", out.maxInflightHandshakes); err != nil {
			return out, err
		}
	}
	if !explicit["max-handshakes-per-source"] {
		if out.maxHandshakesPerSource, err = envInt(getenv, "QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE", out.maxHandshakesPerSource); err != nil {
			return out, err
		}
	}
	if !explicit["register-burst"] {
		if out.registerBurst, err = envInt(getenv, "QUICKRELAY_REGISTER_BURST", out.registerBurst); err != nil {
			return out, err
		}
	}
	if !explicit["register-refill"] {
		if out.registerRefill, err = envDuration(getenv, "QUICKRELAY_REGISTER_REFILL", out.registerRefill); err != nil {
			return out, err
		}
	}
	if !explicit["max-pending"] {
		if out.maxPending, err = envInt(getenv, "QUICKRELAY_MAX_PENDING", out.maxPending); err != nil {
			return out, err
		}
	}
	if !explicit["max-auth-failures"] {
		if out.maxAuthFailures, err = envInt(getenv, "QUICKRELAY_MAX_AUTH_FAILURES", out.maxAuthFailures); err != nil {
			return out, err
		}
	}
	return out, nil
}

// newRelayConfig wires the resolved limits into the store configuration.
func newRelayConfig(sessionTTL, tokenTTL, codeTTL time.Duration, externalURL string, limits serverLimits, onSessionEvent func(relay.Session, string)) relay.Config {
	return relay.Config{
		SessionTTL:     sessionTTL,
		TokenTTL:       tokenTTL,
		ExternalURL:    externalURL,
		CodeTTL:        codeTTL,
		MaxPending:     limits.maxPending,
		RegisterBurst:  limits.registerBurst,
		RegisterRefill: limits.registerRefill,
		OnSessionEvent: onSessionEvent,
	}
}

// handlerConfig wires the resolved limits and the trusted header into the
// WebSocket handler.
func handlerConfig(audit relay.AuditWriter, trustedHeader string, limits serverLimits) relay.HandlerConfig {
	return relay.HandlerConfig{
		Audit:                  audit,
		TrustedProxyHeader:     trustedHeader,
		HandshakeTimeout:       limits.handshakeTimeout,
		MaxInflightHandshakes:  limits.maxInflightHandshakes,
		MaxHandshakesPerSource: limits.maxHandshakesPerSource,
		MaxAuthFailures:        limits.maxAuthFailures,
	}
}

// validate rejects flag values that would otherwise fall back to defaults
// silently; an explicit flag must be positive, matching the environment rules.
func (l serverLimits) validate() error {
	checks := []struct {
		ok  bool
		msg string
	}{
		{l.handshakeTimeout > 0, "--handshake-timeout must be positive"},
		{l.maxInflightHandshakes > 0, "--max-inflight-handshakes must be positive"},
		{l.maxHandshakesPerSource > 0, "--max-handshakes-per-source must be positive"},
		{l.registerBurst > 0, "--register-burst must be positive"},
		{l.registerRefill > 0, "--register-refill must be positive"},
		{l.maxPending > 0, "--max-pending must be positive"},
		{l.maxAuthFailures > 0, "--max-auth-failures must be positive"},
	}
	for _, c := range checks {
		if !c.ok {
			return errors.New(c.msg)
		}
	}
	return nil
}

func envInt(getenv func(string) string, key string, fallback int) (int, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	if v <= 0 {
		return 0, fmt.Errorf("%s must be positive, got %d", key, v)
	}
	return v, nil
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration: %w", key, err)
	}
	if v <= 0 {
		return 0, fmt.Errorf("%s must be positive, got %s", key, v)
	}
	return v, nil
}

// rateLimitWarning explains the single-key rate limiting that an empty
// trusted-proxy header produces. The listener always binds the wildcard
// address, so without a trusted forwarded header every client behind a
// reverse proxy shares the proxy's address as its rate-limit key: one
// anonymous client can exhaust the registration bucket, the in-flight
// handshake budgets and the agent auth failure budget for all users. The
// relay cannot tell whether a proxy is in front, so the check warns
// conservatively; a direct same-origin deployment can ignore it.
func rateLimitWarning(trustedHeader string) string {
	if trustedHeader != "" {
		return ""
	}
	return "warning: QUICKRELAY_TRUSTED_PROXY_HEADER is empty; clients behind a reverse proxy all share one rate-limit key, so a single anonymous client can exhaust registration and handshake budgets for everyone. Set --trusted-proxy-header X-Forwarded-For (or QUICKRELAY_TRUSTED_PROXY_HEADER) when a single trusted proxy overwrites that header."
}

// trustedProxyNotice is the startup note for a configured trusted header.
// Trust now keys per-source budgets on that header, so the single edge must
// overwrite it; an appending or multi-hop edge lets clients pick their own
// rate-limit key. Empty input produces no notice (the collapsed-key warning
// covers that case).
func trustedProxyNotice(trustedHeader string) string {
	if trustedHeader == "" {
		return ""
	}
	return "info: trusting " + trustedHeader + " for the client source address; the edge in front must overwrite that header, never append client-supplied values. Do not enable it behind a multi-hop proxy or a PaaS router that passes client values through."
}

// startupRateLimitNotice picks the startup disclosure: the collapsed-key
// warning when no trusted header is configured, or the info note that the
// configured header must be edge-overwritten. Exactly one of them is printed
// so every deployment reads how its per-source budgets are keyed.
func startupRateLimitNotice(trustedHeader string) string {
	if w := rateLimitWarning(trustedHeader); w != "" {
		return w
	}
	return trustedProxyNotice(trustedHeader)
}

// startupLogger builds the server logger and prints the startup disclosure
// for the resolved trusted header. Main goes through this constructor so the
// notice wiring is exercised by tests, not only the notice helpers.
func startupLogger(trustedHeader string, out io.Writer) *log.Logger {
	logger := log.New(out, "quickrelay: ", log.LstdFlags|log.LUTC)
	if n := startupRateLimitNotice(trustedHeader); n != "" {
		logger.Print(n)
	}
	return logger
}

// validateExternalURL rejects a base URL the server cannot use: the scheme
// must be http or https because it decides the console cookie's Secure
// attribute, and a host is required because every remote link is built from
// this base. Failing at startup beats silently weakening cookies or handing
// out links that cannot work.
func validateExternalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("malformed URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return fmt.Errorf("scheme %q must be http or https", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("missing host")
	}
	return nil
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

const (
	// serverReadHeaderTimeout bounds the request-header read, which is the
	// slow-header defense; WebSocket reads after the upgrade set their own
	// deadlines.
	serverReadHeaderTimeout = 10 * time.Second
	// serverIdleTimeout closes idle keep-alive connections. It does not apply
	// to upgraded WebSocket connections, so long-lived tunnels are unaffected.
	serverIdleTimeout = 120 * time.Second
	// consoleRequestTimeout bounds a non-WebSocket console request. Download
	// responses stream file bodies and are exempt: buffering a binary behind
	// TimeoutHandler would hold the whole file in memory.
	consoleRequestTimeout = 30 * time.Second
)

// newHTTPServer builds the production HTTP server with the timeouts the relay
// relies on. WriteTimeout is deliberately absent: it would cut long-lived
// WebSocket streams instead of only holding a handler to a deadline.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
}

// prepareDataDir creates the audit directory with owner-only permissions and
// tightens an existing one. It changes only the directory itself, never its
// contents: the operator may have placed readable backups or files there.
func prepareDataDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("tighten data directory permissions: %w", err)
	}
	return nil
}

// newRootHandler wraps the production router so a raw traversal path under
// /dl/ gets a 404 before ServeMux can clean it into a 307 redirect.
func newRootHandler(wsHandler, webConsole http.Handler) http.Handler {
	return newRootHandlerWithTimeout(wsHandler, webConsole, consoleRequestTimeout)
}

func newRootHandlerWithTimeout(wsHandler, webConsole http.Handler, timeout time.Duration) http.Handler {
	timedConsole := http.TimeoutHandler(webConsole, timeout, "请求超时，请重试")
	mux := http.NewServeMux()
	mux.Handle("/ws/", wsHandler)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/") {
			webConsole.ServeHTTP(w, r)
			return
		}
		timedConsole.ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/") && !console.ValidDownloadPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
