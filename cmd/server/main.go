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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdownCtx)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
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
