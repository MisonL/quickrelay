package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/relay"
)

func TestRootRejectsRawDownloadTraversal(t *testing.T) {
	var consoleHit bool
	webConsole := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consoleHit = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(newRootHandler(http.NotFoundHandler(), webConsole))
	defer srv.Close()

	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	for _, path := range []string{"/dl/../secret.txt", "/dl/%2e%2e/secret.txt", "/dl/./x", "/dl/a//b"} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s first hop = %d, want 404", path, resp.StatusCode)
		}
	}
	if consoleHit {
		t.Fatal("a traversal request reached the console handler")
	}
}

// TestValidateExternalURL pins the startup check that turns a scheme typo from
// a silent cookie downgrade (or broken links) into a fatal configuration error.
func TestValidateExternalURL(t *testing.T) {
	valid := []string{
		"https://relay.example.com",
		"HTTPS://relay.example.com",
		"http://192.0.2.10:8080",
	}
	for _, raw := range valid {
		if err := validateExternalURL(raw); err != nil {
			t.Fatalf("validateExternalURL(%q) = %v, want nil", raw, err)
		}
	}
	invalid := []string{
		"",
		"relay.example.com",
		"ftp://relay.example.com",
		"wss://relay.example.com",
		"https:/relay.example.com",
		"https://",
		"://relay.example.com",
	}
	for _, raw := range invalid {
		if err := validateExternalURL(raw); err == nil {
			t.Fatalf("validateExternalURL(%q) accepted an unusable base URL", raw)
		}
	}
}

func TestRootRoutesValidPaths(t *testing.T) {
	consoleHit := false
	wsHit := false
	webConsole := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consoleHit = true
		w.WriteHeader(http.StatusOK)
	})
	wsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wsHit = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(newRootHandler(wsHandler, webConsole))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/dl/ok.bin")
	if err != nil {
		t.Fatalf("valid download: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !consoleHit {
		t.Fatalf("valid download status = %d, console hit = %v", resp.StatusCode, consoleHit)
	}
	resp, err = srv.Client().Get(srv.URL + "/ws/host")
	if err != nil {
		t.Fatalf("ws route: %v", err)
	}
	resp.Body.Close()
	if !wsHit {
		t.Fatal("ws route did not reach the websocket handler")
	}
}

// TestShutdownClosesSessionsAndStopsServer covers the SIGTERM path without
// starting a real process: shutdown must close every live session with the
// shutdown reason (which settles in-flight audit records) before the HTTP
// server stops accepting.
func TestShutdownClosesSessionsAndStopsServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := console.OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer audit.Close()
	st := relay.NewStore(relay.Config{
		SessionTTL:     time.Minute,
		TokenTTL:       time.Minute,
		ExternalURL:    "https://relay.example.test",
		OnSessionEvent: audit.OnSessionEvent,
	})
	defer st.Stop()
	audit.SetStore(st)

	sess, err := st.Register(relay.HostInfo{Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: "ssh-ed25519 AAAA host"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	addr := ln.Addr().String()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := client.Get("http://" + addr)
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("test server never served: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	shutdown(context.Background(), srv, st, "relay-shutdown")

	got, ok := st.Get(sess.ID)
	if !ok || got.State != relay.StateClosed {
		t.Fatalf("session after shutdown = %+v (found %v), want closed", got, ok)
	}
	if got.CloseReason != "relay-shutdown" {
		t.Fatalf("close reason = %q, want relay-shutdown", got.CloseReason)
	}
	if _, err := client.Get("http://" + addr); err == nil {
		t.Fatal("HTTP server still accepts connections after shutdown")
	}
	// Tolerate a lazily reaped session's close event racing the read.
	deadline = time.Now().Add(2 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read audit: %v", err)
		}
		if strings.Contains(string(raw), `"reason":"relay-shutdown"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("audit log lacks the relay-shutdown close record")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A second call is harmless and does not change the recorded reason.
	shutdown(context.Background(), srv, st, "relay-shutdown")
}
