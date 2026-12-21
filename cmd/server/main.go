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
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/relay"
	"github.com/MisonL/quickrelay/internal/serverurl"
)

// Documented defaults for the three TTLs. They are flags only (no QUICKRELAY_*
// environment variable), but live here so defaultLimits and newServerFlagSet
// cannot drift apart.
const (
	defaultSessionTTL = 30 * time.Minute
	defaultTokenTTL   = 5 * time.Minute
	defaultCodeTTL    = 10 * time.Minute
)

type serverOptions struct {
	port int
	// portEnvErr is the malformed-PORT error captured when the flag set was
	// built. It only fails startup when --port was not given explicitly (an
	// explicit flag wins outright, like every other limit).
	portEnvErr             error
	externalURL            string
	adminPassword          string
	downloadsDir           string
	dataDir                string
	sessionTTL             time.Duration
	tokenTTL               time.Duration
	codeTTL                time.Duration
	trustedProxy           string
	handshakeTimeout       time.Duration
	maxInflightHandshakes  int
	maxHandshakesPerSource int
	registerBurst          int
	registerRefill         time.Duration
	maxPending             int
	maxAuthFailures        int
	heartbeatInterval      time.Duration
	heartbeatTimeout       time.Duration
}

// portFromEnv resolves the PORT environment default. An empty value keeps
// fallback; a non-numeric or out-of-range value is an error instead of being
// silently replaced by 8080, so a typo cannot start the server on another
// port than configured.
func portFromEnv(getenv func(string) string, fallback int) (int, error) {
	raw := getenv("PORT")
	if raw == "" {
		return fallback, nil
	}
	p, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("PORT must be an integer: %w", err)
	}
	if err := validatePort(p, "PORT"); err != nil {
		return 0, err
	}
	return p, nil
}

// validatePort rejects a listen port outside the TCP range.
func validatePort(port int, source string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s must be within 1-65535, got %d", source, port)
	}
	return nil
}

// newServerFlagSet registers the server flags in a fresh set so tests can
// assert the administrator password has no flag at all. The password itself
// is env-only: a flag would put it in the process command line, where every
// local user can read it with ps.
func newServerFlagSet() (*flag.FlagSet, *serverOptions) {
	opts := &serverOptions{adminPassword: os.Getenv("ADMIN_PASSWORD")}
	defaultPort, portErr := portFromEnv(os.Getenv, 8080)
	// The flag default falls back to the documented value on a malformed PORT
	// so flag parsing can still run and an explicit --port wins outright; main
	// turns a malformed PORT into a startup failure when no flag was given.
	opts.portEnvErr = portErr
	if portErr != nil {
		defaultPort = 8080
	}
	fs := flag.NewFlagSet("quickrelay-server", flag.ExitOnError)
	fs.IntVar(&opts.port, "port", defaultPort, "plain HTTP/WS listen port (TLS is terminated by the edge)")
	fs.StringVar(&opts.externalURL, "external-url", os.Getenv("QUICKRELAY_EXTERNAL_URL"), "public base URL used in remote links, e.g. https://relay.example.com")
	fs.StringVar(&opts.downloadsDir, "downloads-dir", os.Getenv("QUICKRELAY_DOWNLOADS_DIR"), "directory with host/agent binaries served by the download page")
	fs.StringVar(&opts.dataDir, "data-dir", envOr("QUICKRELAY_DATA_DIR", "data"), "directory for the persisted audit log")
	fs.DurationVar(&opts.sessionTTL, "session-ttl", defaultSessionTTL, "session lifetime before automatic teardown")
	fs.DurationVar(&opts.tokenTTL, "token-ttl", defaultTokenTTL, "one-time remote link token lifetime")
	fs.DurationVar(&opts.codeTTL, "code-ttl", defaultCodeTTL, "pairing-code validity before a pending session expires")
	// The trusted header keeps its plain environment default: an empty value
	// there means "do not trust any forwarded header", which must stay
	// distinguishable from "unset".
	fs.StringVar(&opts.trustedProxy, "trusted-proxy-header", os.Getenv("QUICKRELAY_TRUSTED_PROXY_HEADER"), "optional header carrying the real client IP behind a trusted proxy; empty ignores forwarded headers")
	fs.DurationVar(&opts.handshakeTimeout, "handshake-timeout", relay.DefaultHandshakeTimeout, "first-frame handshake timeout for host/agent registrations (QUICKRELAY_HANDSHAKE_TIMEOUT)")
	fs.IntVar(&opts.maxInflightHandshakes, "max-inflight-handshakes", relay.DefaultMaxInflightHandshakes, "global cap on upgrades awaiting their first frame, counted per endpoint (QUICKRELAY_MAX_INFLIGHT_HANDSHAKES)")
	fs.IntVar(&opts.maxHandshakesPerSource, "max-handshakes-per-source", relay.DefaultMaxHandshakesPerSource, "per-source cap on upgrades awaiting their first frame, counted per endpoint (QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE)")
	fs.IntVar(&opts.registerBurst, "register-burst", relay.DefaultRegisterBurst, "per-source registration token bucket size (QUICKRELAY_REGISTER_BURST)")
	fs.DurationVar(&opts.registerRefill, "register-refill", relay.DefaultRegisterRefill, "time to regain one registration token (QUICKRELAY_REGISTER_REFILL)")
	fs.IntVar(&opts.maxPending, "max-pending", relay.DefaultMaxPendingSessions, "cap on sessions waiting for approval (QUICKRELAY_MAX_PENDING)")
	fs.IntVar(&opts.maxAuthFailures, "max-auth-failures", relay.DefaultAuthBurst, "per-source agent authentication failures allowed per minute (QUICKRELAY_MAX_AUTH_FAILURES)")
	fs.DurationVar(&opts.heartbeatInterval, "heartbeat-interval", relay.DefaultHeartbeatInterval, "heartbeat ping interval for live host/agent peers (QUICKRELAY_HEARTBEAT_INTERVAL)")
	fs.DurationVar(&opts.heartbeatTimeout, "heartbeat-timeout", relay.DefaultHeartbeatTimeout, "how long a heartbeat ping write or pong wait may take before the peer closes as heartbeat-timeout (QUICKRELAY_HEARTBEAT_TIMEOUT)")
	return fs, opts
}

func main() {
	fs, opts := newServerFlagSet()
	fs.Parse(os.Args[1:])

	// An explicitly given flag wins outright: its environment variable is not
	// even parsed, so a stale malformed variable cannot block a valid command
	// line. Otherwise env applies, then the flag default (the documented
	// value).
	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	limits, err := resolveLimits(serverLimitsFromOptions(opts), explicit, os.Getenv)
	if err != nil {
		fatal("server: " + err.Error())
	}
	if err := limits.validate(); err != nil {
		fatal("server: " + err.Error())
	}
	// A malformed PORT fails startup unless --port was given explicitly (an
	// explicit flag wins outright, like every other limit), and the effective
	// port must be a usable TCP port either way.
	if !explicit["port"] && opts.portEnvErr != nil {
		fatal("server: " + opts.portEnvErr.Error())
	}
	if err := validatePort(opts.port, "--port"); err != nil {
		fatal("server: " + err.Error())
	}

	if opts.externalURL == "" {
		fatal("server: --external-url or QUICKRELAY_EXTERNAL_URL is required")
	}
	if err := validateExternalURL(opts.externalURL); err != nil {
		fatal("server: invalid --external-url: " + err.Error())
	}
	if opts.adminPassword == "" {
		fatal("server: ADMIN_PASSWORD is required")
	}
	if err := prepareDataDir(opts.dataDir); err != nil {
		fatal("server: " + err.Error())
	}

	logger := startupLogger(opts.trustedProxy, os.Stdout)
	audit, err := console.OpenAuditLog(filepath.Join(opts.dataDir, "audit.jsonl"), nil)
	if err != nil {
		fatal("server: " + err.Error())
	}
	st := relay.NewStore(newRelayConfig(limits.sessionTTL, limits.tokenTTL, limits.codeTTL,
		strings.TrimRight(opts.externalURL, "/"), limits, audit.OnSessionEvent))
	audit.SetStore(st)
	// The store's janitor also drives the audit retention sweep, so per-session
	// command and transfer tables stop growing with closed sessions.
	st.AddJanitor(audit.Reclaim)
	defer st.Stop()
	defer audit.Close()

	wsMux, wsHandler := relay.NewHandlerConfigWithHandler(st, handlerConfig(audit, opts.trustedProxy, limits))
	webConsole := console.NewMux(st, audit, console.AuthConfig{
		Password:           opts.adminPassword,
		TrustedProxyHeader: opts.trustedProxy,
	})
	webConsole.SetEventSink(audit)
	webConsole.SetLogger(logger)
	if opts.downloadsDir != "" {
		if err := webConsole.EnableDownloads(opts.downloadsDir); err != nil {
			fatal("server: scan downloads directory: " + err.Error())
		}
	}

	root := console.SecurityHeaders(newRootHandler(wsMux, webConsole), webConsole.Secure())

	server := newHTTPServer(net.JoinHostPort("", strconv.Itoa(opts.port)), root)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Printf("listening on :%d external URL %s", opts.port, opts.externalURL)
	serveErr := serve(ctx, server, logger)
	shutdown(context.Background(), server, st, wsHandler, logger, "relay-shutdown")
	if serveErr != nil {
		// A listener that never came up (port taken, no permission on a
		// privileged port) must exit non-zero so systemd and other supervisors
		// see a failed start instead of a clean stop. The settle path above
		// already ran; the audit file is closed explicitly here because
		// os.Exit skips the deferred closes.
		_ = audit.Close()
		os.Exit(1)
	}
}

// serve runs the HTTP server until the context ends (signal or a failed start
// observed elsewhere) or ListenAndServe returns. A listener error is logged and
// returned so the caller can end the process with a non-zero code; a clean
// shutdown (http.ErrServerClosed from server.Shutdown) returns nil.
func serve(ctx context.Context, server *http.Server, logger *log.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		if logger != nil {
			logger.Printf("http server error: %v", err)
		}
		return err
	case <-ctx.Done():
		return nil
	}
}

// handlerDrainTimeout bounds how long shutdown waits for WebSocket handler
// goroutines and bridge copies after every session and handshake was told to
// stop. A handler can still be settling an audit record that raced the close;
// main closes the audit file only after this drain, and a timeout is logged
// instead of silently dropping late records.
var handlerDrainTimeout = 5 * time.Second

// shutdown settles live sessions before the HTTP server stops: every open
// session is closed with the shutdown reason, which makes the relay record
// unfinished commands and transfers as unknown and closes both peers. Without
// this, a SIGTERM would leave "running" records for the next process to guess
// about. The store stays readable until Stop.
func shutdown(ctx context.Context, server *http.Server, st *relay.Store, ws *relay.Handler, logger *log.Logger, reason string) {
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
	// Abort WebSocket connections still waiting for their first frame: they
	// have no session to close and would otherwise hold a handler goroutine
	// until the handshake timeout.
	ws.Shutdown()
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
	// Wait for every WebSocket handler goroutine and bridge copy to return
	// before main closes the audit file: a handler can still be settling an
	// audit record (a start that raced the close, or a late unknown sweep)
	// after its session teardown returned. When the drain does not complete in
	// time the remaining count is logged so the loss is visible.
	drainCtx, cancelDrain := context.WithTimeout(ctx, handlerDrainTimeout)
	defer cancelDrain()
	if !ws.WaitHandlers(drainCtx) && logger != nil {
		logger.Printf("shutdown: %d WebSocket handler(s) still running after %s; audit records written later may be lost", ws.ActiveHandlers(), handlerDrainTimeout)
	}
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
	sessionTTL             time.Duration
	tokenTTL               time.Duration
	codeTTL                time.Duration
	handshakeTimeout       time.Duration
	maxInflightHandshakes  int
	maxHandshakesPerSource int
	registerBurst          int
	registerRefill         time.Duration
	maxPending             int
	maxAuthFailures        int
	heartbeatInterval      time.Duration
	heartbeatTimeout       time.Duration
}

// defaultLimits reads the documented environment overrides on top of the
// documented defaults. Main resolves flags first through resolveLimits; this
// helper keeps the env/default half of the precedence in one testable place.
func defaultLimits(getenv func(string) string) (serverLimits, error) {
	return resolveLimits(serverLimits{
		sessionTTL:             defaultSessionTTL,
		tokenTTL:               defaultTokenTTL,
		codeTTL:                defaultCodeTTL,
		handshakeTimeout:       relay.DefaultHandshakeTimeout,
		maxInflightHandshakes:  relay.DefaultMaxInflightHandshakes,
		maxHandshakesPerSource: relay.DefaultMaxHandshakesPerSource,
		registerBurst:          relay.DefaultRegisterBurst,
		registerRefill:         relay.DefaultRegisterRefill,
		maxPending:             relay.DefaultMaxPendingSessions,
		maxAuthFailures:        relay.DefaultAuthBurst,
		heartbeatInterval:      relay.DefaultHeartbeatInterval,
		heartbeatTimeout:       relay.DefaultHeartbeatTimeout,
	}, nil, getenv)
}

// serverLimitsFromOptions lifts the parsed flags into the limits struct the
// resolver and validate() operate on, so main and the tests share one mapping.
func serverLimitsFromOptions(opts *serverOptions) serverLimits {
	return serverLimits{
		sessionTTL:             opts.sessionTTL,
		tokenTTL:               opts.tokenTTL,
		codeTTL:                opts.codeTTL,
		handshakeTimeout:       opts.handshakeTimeout,
		maxInflightHandshakes:  opts.maxInflightHandshakes,
		maxHandshakesPerSource: opts.maxHandshakesPerSource,
		registerBurst:          opts.registerBurst,
		registerRefill:         opts.registerRefill,
		maxPending:             opts.maxPending,
		maxAuthFailures:        opts.maxAuthFailures,
		heartbeatInterval:      opts.heartbeatInterval,
		heartbeatTimeout:       opts.heartbeatTimeout,
	}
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
	if !explicit["heartbeat-interval"] {
		if out.heartbeatInterval, err = envDuration(getenv, "QUICKRELAY_HEARTBEAT_INTERVAL", out.heartbeatInterval); err != nil {
			return out, err
		}
	}
	if !explicit["heartbeat-timeout"] {
		if out.heartbeatTimeout, err = envDuration(getenv, "QUICKRELAY_HEARTBEAT_TIMEOUT", out.heartbeatTimeout); err != nil {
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
		HeartbeatInterval:      limits.heartbeatInterval,
		HeartbeatTimeout:       limits.heartbeatTimeout,
	}
}

// validate rejects flag values that would otherwise fall back to defaults
// silently; an explicit flag must be positive, matching the environment rules.
func (l serverLimits) validate() error {
	checks := []struct {
		ok  bool
		msg string
	}{
		{l.sessionTTL > 0, "--session-ttl must be positive"},
		{l.tokenTTL > 0, "--token-ttl must be positive"},
		{l.codeTTL > 0, "--code-ttl must be positive"},
		{l.handshakeTimeout > 0, "--handshake-timeout must be positive"},
		{l.maxInflightHandshakes > 0, "--max-inflight-handshakes must be positive"},
		{l.maxHandshakesPerSource > 0, "--max-handshakes-per-source must be positive"},
		{l.registerBurst > 0, "--register-burst must be positive"},
		{l.registerRefill > 0, "--register-refill must be positive"},
		{l.maxPending > 0, "--max-pending must be positive"},
		{l.maxAuthFailures > 0, "--max-auth-failures must be positive"},
		{l.heartbeatInterval > 0, "--heartbeat-interval must be positive"},
		{l.heartbeatTimeout > 0, "--heartbeat-timeout must be positive"},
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
// this base. It runs the same parser as the host and the release gate
// (internal/serverurl), so an external base URL that passes startup is also a
// value a host could dial: no userinfo, no out-of-range port, no whitespace
// or control/format characters, no bad percent escapes, ASCII host. Failing
// at startup beats silently weakening cookies or handing out links that
// cannot work. The shared parser allows a fragment; a base URL with one is
// odd but cannot weaken the cookie or the link builder (console.LinkFor
// overrides the base's own fragment with "token=…" - the fragment is never
// appended to it, a concatenated "#section/#token=…" is one fragment that does
// not start with "token=", which the agent rejects).
func validateExternalURL(raw string) error {
	_, err := serverurl.Parse(raw, "http", "https")
	return err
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
	// consoleReadTimeout bounds reading a console request body. It is shorter
	// than the request timeout so a client that sends headers and stalls the
	// body is cut by the socket read deadline before TimeoutHandler has to
	// wait for the body to drain.
	consoleReadTimeout = 25 * time.Second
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
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect data directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("data directory %q is a symbolic link; refusing to change the target's permissions", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("data directory %q is not a directory", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("tighten data directory permissions: %w", err)
	}
	return nil
}

// newRootHandler wraps the production router so a raw traversal path under
// /dl/ gets a 404 before ServeMux can clean it into a 307 redirect.
func newRootHandler(wsHandler, webConsole http.Handler) http.Handler {
	return newRootHandlerWithTimeouts(wsHandler, webConsole, consoleRequestTimeout, consoleReadTimeout)
}

func newRootHandlerWithTimeout(wsHandler, webConsole http.Handler, timeout time.Duration) http.Handler {
	return newRootHandlerWithTimeouts(wsHandler, webConsole, timeout, consoleReadTimeout)
}

func newRootHandlerWithTimeouts(wsHandler, webConsole http.Handler, requestTimeout, readTimeout time.Duration) http.Handler {
	timedConsole := http.TimeoutHandler(webConsole, requestTimeout, "请求超时，请重试")
	// The read deadline is set only on console requests (not /ws or /dl):
	// it bounds a stalled request body, and a hijacked WebSocket connection
	// never sees this wrapper. Clearing it on return keeps a keep-alive
	// connection usable for the next request.
	readLimited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(readTimeout)); err == nil {
			defer func() {
				_ = rc.SetReadDeadline(time.Time{})
			}()
		}
		timedConsole.ServeHTTP(w, r)
	})
	mux := http.NewServeMux()
	mux.Handle("/ws/", wsHandler)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/") {
			webConsole.ServeHTTP(w, r)
			return
		}
		readLimited.ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/") && !console.ValidDownloadPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
