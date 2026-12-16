// Command server is the relay plus web console: one process serving the
// matchmaking WebSocket endpoints, the console and the download page. TLS is
// terminated by the edge (nginx, Caddy, Cloudflare or a PaaS router).
package main

import (
	"context"
	"flag"
	"fmt"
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
	adminPassword := flag.String("admin-password", os.Getenv("ADMIN_PASSWORD"), "console administrator password (or ADMIN_PASSWORD)")
	downloadsDir := flag.String("downloads-dir", os.Getenv("QUICKRELAY_DOWNLOADS_DIR"), "directory with host/agent binaries served by the download page")
	dataDir := flag.String("data-dir", envOr("QUICKRELAY_DATA_DIR", "data"), "directory for the persisted audit log")
	sessionTTL := flag.Duration("session-ttl", 30*time.Minute, "session lifetime before automatic teardown")
	tokenTTL := flag.Duration("token-ttl", 5*time.Minute, "one-time remote link token lifetime")
	codeTTL := flag.Duration("code-ttl", 10*time.Minute, "pairing-code validity before a pending session expires")
	trustedProxy := flag.String("trusted-proxy-header", os.Getenv("QUICKRELAY_TRUSTED_PROXY_HEADER"), "optional header carrying the real client IP behind a trusted proxy; empty ignores forwarded headers")
	flag.Parse()

	if *externalURL == "" {
		fatal("server: --external-url or QUICKRELAY_EXTERNAL_URL is required")
	}
	if err := validateExternalURL(*externalURL); err != nil {
		fatal("server: invalid --external-url: " + err.Error())
	}
	if *adminPassword == "" {
		fatal("server: --admin-password or ADMIN_PASSWORD is required")
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		fatal("server: create data directory: " + err.Error())
	}

	logger := log.New(os.Stdout, "quickrelay: ", log.LstdFlags|log.LUTC)
	audit, err := console.OpenAuditLog(filepath.Join(*dataDir, "audit.jsonl"), nil)
	if err != nil {
		fatal("server: " + err.Error())
	}
	st := relay.NewStore(relay.Config{
		SessionTTL:     *sessionTTL,
		TokenTTL:       *tokenTTL,
		ExternalURL:    strings.TrimRight(*externalURL, "/"),
		CodeTTL:        *codeTTL,
		OnSessionEvent: audit.OnSessionEvent,
	})
	audit.SetStore(st)
	// The store's janitor also drives the audit retention sweep, so per-session
	// command and transfer tables stop growing with closed sessions.
	st.AddJanitor(audit.Reclaim)
	defer st.Stop()
	defer audit.Close()

	wsHandler := relay.NewHandlerConfig(st, relay.HandlerConfig{
		Audit:              audit,
		TrustedProxyHeader: *trustedProxy,
	})
	webConsole := console.NewMux(st, audit, console.AuthConfig{
		Password:           *adminPassword,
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

	server := &http.Server{
		Addr:              net.JoinHostPort("", strconv.Itoa(*port)),
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
	}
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

// newRootHandler wraps the production router so a raw traversal path under
// /dl/ gets a 404 before ServeMux can clean it into a 307 redirect.
func newRootHandler(wsHandler, webConsole http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/ws/", wsHandler)
	mux.Handle("/", webConsole)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/dl/") && !console.ValidDownloadPath(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
