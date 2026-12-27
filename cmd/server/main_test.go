package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/proto"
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
		"https://relay.example.com:8443/base?x=1",
		"https://[::1]:8443/path",
		"https://relay.example.com/#fragment", // the shared parser allows a fragment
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
		// The shared parser's rules now apply to the base URL too: a value
		// with userinfo, an out-of-range port, whitespace/control characters,
		// a non-ASCII host or a bad escape would be carried into every remote
		// link that console.LinkFor builds from this base.
		"https://user:pass@relay.example.com",
		"https://u@relay.example.com",
		"https://relay.example.com:0",
		"https://relay.example.com:65536",
		"https://relay.example.com/a b",
		"https://relay.example.com/\x01",
		"https://例え.jp",
		`https://relay.example.com\bad`,
		"https://relay.example.com/%zz",
	}
	for _, raw := range invalid {
		err := validateExternalURL(raw)
		if err == nil {
			t.Fatalf("validateExternalURL(%q) accepted an unusable base URL", raw)
		}
		if strings.Contains(err.Error(), "user:pass") {
			t.Fatalf("validateExternalURL(%q) error echoes credentials: %v", raw, err)
		}
	}
}

// TestExternalURLLinkChainIsParsableByAgent is the F2 contract test across the
// whole remote-link chain: startup validation (validateExternalURL), console
// rendering (console.LinkFor) and the agent's parser (agent.ParseRemoteLink).
// A base URL carrying its own fragment used to produce "#frag/#token=...",
// which the agent rejects because the fragment does not start with "token=".
func TestExternalURLLinkChainIsParsableByAgent(t *testing.T) {
	const token = "chain-Token_01"
	cases := []struct{ base, wantEndpoint string }{
		{"https://relay.example.com", "wss://relay.example.com/ws/agent"},
		{"https://relay.example.com/#stale", "wss://relay.example.com/ws/agent"},
		{"https://relay.example.com/base#stale", "wss://relay.example.com/base/ws/agent"},
		{"https://relay.example.com:8443/base?x=1", "wss://relay.example.com:8443/base/ws/agent"},
		{"https://relay.example.com:8443/base?x=1#stale", "wss://relay.example.com:8443/base/ws/agent"},
		{"http://192.0.2.10:8080/prefix#stale", "ws://192.0.2.10:8080/prefix/ws/agent"},
		{"https://[::1]:8443/path#stale", "wss://[::1]:8443/path/ws/agent"},
	}
	for _, tc := range cases {
		if err := validateExternalURL(tc.base); err != nil {
			t.Fatalf("validateExternalURL(%q) = %v", tc.base, err)
		}
		// main() stores the configured base URL with trailing slashes trimmed.
		link := console.LinkFor(strings.TrimRight(tc.base, "/"), token)
		endpoint, got, err := agent.ParseRemoteLink(link)
		if err != nil {
			t.Fatalf("agent.ParseRemoteLink(link(%q) = %q) = %v", tc.base, link, err)
		}
		if got != token {
			t.Fatalf("link(%q) = %q carries token %q, want %q", tc.base, link, got, token)
		}
		if endpoint != tc.wantEndpoint {
			t.Fatalf("link(%q) = %q gives endpoint %q, want %q", tc.base, link, endpoint, tc.wantEndpoint)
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

// TestNewHTTPServerTimeouts pins the timeouts the relay relies on. A
// WriteTimeout would cut WebSocket streams, so its absence is part of the
// contract.
func TestNewHTTPServerTimeouts(t *testing.T) {
	srv := newHTTPServer(":0", http.NotFoundHandler())
	if srv.ReadHeaderTimeout != serverReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", srv.ReadHeaderTimeout, serverReadHeaderTimeout)
	}
	if srv.IdleTimeout != serverIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", srv.IdleTimeout, serverIdleTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %v, want 0 so long-lived WebSocket streams are not cut", srv.WriteTimeout)
	}
}

// TestConsoleRequestTimeoutAndDownloadExemption checks the non-WebSocket
// request deadline and the deliberate exemption for downloads, whose bodies
// stream file contents instead of buffering them.
func TestConsoleRequestTimeoutAndDownloadExemption(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("served"))
	})
	root := console.SecurityHeaders(newRootHandlerWithTimeout(http.NotFoundHandler(), handler, 30*time.Millisecond), true)
	srv := httptest.NewServer(root)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/login")
	if err != nil {
		t.Fatalf("slow console request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("slow console request status = %d, want 503", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("503 X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got == "" {
		t.Fatal("503 is missing Strict-Transport-Security over the HTTPS console")
	}

	resp, err = srv.Client().Get(srv.URL + "/dl/host.exe")
	if err != nil {
		t.Fatalf("slow download request: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(raw) != "served" {
		t.Fatalf("download response status = %d body = %q, want the streamed body", resp.StatusCode, string(raw))
	}
}

// TestSlowRequestBodyBoundedByReadDeadline sends headers with a body length
// but only one body byte. The socket read deadline must cut the blocked
// ParseForm well before the request timeout, instead of leaving the connection
// to be drained for the full timeout window.
func TestSlowRequestBodyBoundedByReadDeadline(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	root := newRootHandlerWithTimeouts(http.NotFoundHandler(), handler, 2*time.Second, 100*time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: root}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "POST /login HTTP/1.1\r\nHost: test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 64\r\nConnection: close\r\n\r\np"); err != nil {
		t.Fatalf("write partial request: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	elapsed := time.Since(start)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("slow body status = %d, want 400 or 503", resp.StatusCode)
		}
	}
	if elapsed > time.Second {
		t.Fatalf("slow body was not cut by the read deadline: elapsed %v", elapsed)
	}

	// A normal request on the same wrapper still succeeds.
	normal := httptest.NewServer(root)
	defer normal.Close()
	okResp, err := normal.Client().Get(normal.URL + "/login")
	if err != nil {
		t.Fatalf("normal request: %v", err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("normal request status = %d, want 200", okResp.StatusCode)
	}
}

// TestWebSocketUnaffectedByConsoleReadDeadline proves the read deadline is
// confined to console requests: a WebSocket handler runs past the console
// timeout and still reads a frame sent after it.
func TestWebSocketUnaffectedByConsoleReadDeadline(t *testing.T) {
	wsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusNormalClosure, "")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		_ = c.Write(ctx, typ, data)
	})
	root := newRootHandlerWithTimeouts(wsHandler, http.NotFoundHandler(), 200*time.Millisecond, 100*time.Millisecond)
	srv := httptest.NewServer(root)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, srv.URL+"/ws/test", nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	time.Sleep(200 * time.Millisecond) // both console deadlines have passed
	if err := conn.Write(ctx, websocket.MessageText, []byte("still-alive")); err != nil {
		t.Fatalf("write after console deadlines: %v", err)
	}
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read after console deadlines: %v", err)
	}
	if string(data) != "still-alive" {
		t.Fatalf("websocket echo = %q, want still-alive", data)
	}
}

// TestServerFlagSetHasNoAdminPassword pins the env-only administrator
// password: reintroducing a flag would put the secret in the process command
// line and make this assertion fail.
func TestServerFlagSetHasNoAdminPassword(t *testing.T) {
	fs, _ := newServerFlagSet()
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "admin-password" {
			t.Fatal("server flag set exposes admin-password")
		}
	})
}

// TestPrepareDataDirTightensDirectoryOnly covers the startup permission
// change: the audit directory itself becomes 0700 while existing contents
// keep their modes.
func TestPrepareDataDirTightensDirectoryOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows file modes do not carry the Unix permission bits this test checks")
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod data: %v", err)
	}
	file := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(file, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatalf("chmod audit: %v", err)
	}

	if err := prepareDataDir(dir); err != nil {
		t.Fatalf("prepareDataDir: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat data dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("data dir mode = %04o, want 0700", perm)
	}
	fileInfo, err := os.Stat(file)
	if err != nil {
		t.Fatalf("stat audit file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o644 {
		t.Fatalf("existing file mode = %04o, want it left at 0644", perm)
	}

	fresh := filepath.Join(t.TempDir(), "nested", "data")
	if err := prepareDataDir(fresh); err != nil {
		t.Fatalf("prepareDataDir on a missing directory: %v", err)
	}
	if info, err := os.Stat(fresh); err != nil {
		t.Fatalf("stat fresh data dir: %v", err)
	} else if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("fresh data dir mode = %04o, want 0700", perm)
	}
}

// TestPrepareDataDirRejectsSymlink prevents os.Chmod from following a link
// and tightening the permissions of an unrelated target directory.
func TestPrepareDataDirRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs extra privileges on Windows")
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatalf("chmod target: %v", err)
	}
	link := filepath.Join(t.TempDir(), "data-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	err := prepareDataDir(link)
	if err == nil {
		t.Fatal("prepareDataDir accepted a symlinked data directory")
	}
	if !strings.Contains(err.Error(), "符号链接") {
		t.Fatalf("error = %q, want an explanation naming the symbolic link", err)
	}
	info, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatalf("stat target: %v", statErr)
	}
	if perm := info.Mode().Perm(); perm != 0o755 {
		t.Fatalf("symlink target mode = %04o, want 0755 unchanged", perm)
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
	wsMux, wsHandler := relay.NewHandlerConfigWithHandler(st, relay.HandlerConfig{Audit: audit})
	srv := &http.Server{Handler: wsMux}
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

	shutdown(context.Background(), srv, st, wsHandler, nil, "relay-shutdown")

	got, ok := st.Get(sess.ID)
	if !ok || got.State != relay.StateClosed {
		// Session carries the pairing code, so %+v would dump the code into
		// the failure log; print only the decision fields.
		var state, reason string
		if ok {
			state, reason = string(got.State), got.CloseReason
		}
		t.Fatalf("session after shutdown: found=%v state=%q reason=%q, want closed", ok, state, reason)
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
	shutdown(context.Background(), srv, st, wsHandler, nil, "relay-shutdown")
}

// TestShutdownSettlesPendingAuditBeforeClosingFile covers the shutdown race
// the r4 review probed: a session with an in-flight audit start must have its
// unknown result written before the audit file closes, and reopening the log
// must not need another settlement pass.
func TestShutdownSettlesPendingAuditBeforeClosingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := console.OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	closedAudit := false
	t.Cleanup(func() {
		if !closedAudit {
			_ = audit.Close()
		}
	})

	st := relay.NewStore(relay.Config{
		SessionTTL:     time.Minute,
		TokenTTL:       time.Minute,
		ExternalURL:    "https://relay.example.test",
		OnSessionEvent: audit.OnSessionEvent,
	})
	defer st.Stop()
	audit.SetStore(st)
	// A deliberately slow subscriber makes the guarantee observable: shutdown
	// must not return (and the audit file must not close) before every close
	// subscriber, including teardown's unknown settlement, has finished.
	slowDone := make(chan struct{})
	st.SubscribeClose(func(string, string) {
		time.Sleep(100 * time.Millisecond)
		close(slowDone)
	})
	mux, wsHandler := relay.NewHandlerConfigWithHandler(st, relay.HandlerConfig{Audit: audit})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	addr := ln.Addr().String()

	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hostWS, _, err := websocket.Dial(dialCtx, "ws://"+addr+"/ws/host", nil)
	if err != nil {
		t.Fatalf("dial host: %v", err)
	}
	defer hostWS.Close(websocket.StatusNormalClosure, "")
	hostFC := proto.NewFrameConn(hostWS)
	hostDispatch := proto.NewDispatch(hostFC)

	writeJSON := func(fc proto.FrameConn, typ string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %s: %v", typ, err)
		}
		if err := fc.WriteFrame(context.Background(), proto.Frame{Type: typ, JSON: raw}); err != nil {
			t.Fatalf("write %s: %v", typ, err)
		}
	}
	readControl := func(d *proto.Dispatch) proto.Frame {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		f, err := d.ReadControl(ctx)
		if err != nil {
			t.Fatalf("read control: %v", err)
		}
		return f
	}

	writeJSON(hostFC, proto.FrameHello, map[string]string{
		"hostname": "PC-TEST", "os": "windows", "arch": "amd64", "version": "test",
		"host_pubkey": "ssh-ed25519 AAAA host",
	})
	registered := readControl(hostDispatch)
	if registered.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want registered", registered.Type)
	}
	var reg struct {
		Code      string `json:"code"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(registered.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	token, err := st.Approve(reg.SessionID, reg.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	agentWS, _, err := websocket.Dial(dialCtx, "ws://"+addr+"/ws/agent", nil)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	defer agentWS.Close(websocket.StatusNormalClosure, "")
	agentFC := proto.NewFrameConn(agentWS)
	agentDispatch := proto.NewDispatch(agentFC)
	writeJSON(agentFC, proto.FrameAgentHello, map[string]string{
		"token": token, "pubkey": "ssh-ed25519 AAAA agent",
	})
	if ready := readControl(agentDispatch); ready.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want ready", ready.Type)
	}

	// Leave one audited FileCmd start in flight: the relay tracks it as pending.
	writeJSON(hostFC, proto.FrameCmd, map[string]any{
		"kind": "file", "phase": "start", "id": 1, "dir": "remove", "path": "/srv/pending.bin",
	})
	for {
		f := readControl(hostDispatch)
		if f.Type == proto.FrameAck {
			break
		}
	}

	shutdown(context.Background(), srv, st, wsHandler, nil, "relay-shutdown")
	select {
	case <-slowDone:
	default:
		t.Fatal("shutdown returned before its close subscribers finished")
	}
	// Mirror production: the audit file closes immediately after shutdown.
	if err := audit.Close(); err != nil {
		t.Fatalf("close audit: %v", err)
	}
	closedAudit = true

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(raw), `"kind":"file-result"`) || !strings.Contains(string(raw), `"status":"unknown"`) {
		t.Fatalf("pending record was not settled before the audit file closed:\n%s", raw)
	}
	if n := strings.Count(string(raw), `"status":"unknown"`); n != 1 {
		t.Fatalf("unknown records = %d, want 1", n)
	}

	// Reopening must not add a second settlement for the same record.
	reopened, err := console.OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("reopen audit: %v", err)
	}
	defer reopened.Close()
	files := reopened.Files(reg.SessionID)
	if len(files) != 1 || files[0].Status != "unknown" || files[0].Dir != "remove" || files[0].Path != "/srv/pending.bin" {
		t.Fatalf("reopened file records = %+v, want one unknown remove record", files)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit after reopen: %v", err)
	}
	if n := strings.Count(string(raw), `"status":"unknown"`); n != 1 {
		t.Fatalf("unknown records after reopen = %d, want 1", n)
	}
}

// TestDefaultLimitsReadsEnv pins that the abuse limits are deployment-tunable
// through the documented variables: if the environment read is dropped, the
// widened values below fall back to defaults and the assertions fail.
func TestDefaultLimitsReadsEnv(t *testing.T) {
	env := map[string]string{
		"QUICKRELAY_HANDSHAKE_TIMEOUT":         "45s",
		"QUICKRELAY_MAX_INFLIGHT_HANDSHAKES":   "256",
		"QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE": "40",
		"QUICKRELAY_REGISTER_BURST":            "20",
		"QUICKRELAY_REGISTER_REFILL":           "2s",
		"QUICKRELAY_MAX_PENDING":               "300",
		"QUICKRELAY_MAX_AUTH_FAILURES":         "50",
		"QUICKRELAY_HEARTBEAT_INTERVAL":        "45s",
		"QUICKRELAY_HEARTBEAT_TIMEOUT":         "15s",
	}
	got, err := defaultLimits(func(key string) string { return env[key] })
	if err != nil {
		t.Fatalf("defaultLimits: %v", err)
	}
	want := serverLimits{
		sessionTTL:             defaultSessionTTL,
		tokenTTL:               defaultTokenTTL,
		codeTTL:                defaultCodeTTL,
		handshakeTimeout:       45 * time.Second,
		maxInflightHandshakes:  256,
		maxHandshakesPerSource: 40,
		registerBurst:          20,
		registerRefill:         2 * time.Second,
		maxPending:             300,
		maxAuthFailures:        50,
		heartbeatInterval:      45 * time.Second,
		heartbeatTimeout:       15 * time.Second,
	}
	if got != want {
		t.Fatalf("limits from env = %+v, want %+v", got, want)
	}

	// An unset environment keeps the documented defaults.
	base, err := defaultLimits(func(string) string { return "" })
	if err != nil {
		t.Fatalf("defaultLimits with empty env: %v", err)
	}
	wantBase := serverLimits{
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
	}
	if base != wantBase {
		t.Fatalf("limits with empty env = %+v, want the defaults %+v", base, wantBase)
	}
}

// TestDefaultLimitsRejectsMalformedValues keeps a typo from silently clamping
// a budget: startup must fail instead.
func TestDefaultLimitsRejectsMalformedValues(t *testing.T) {
	for key, value := range map[string]string{
		"QUICKRELAY_HANDSHAKE_TIMEOUT":         "soon",
		"QUICKRELAY_MAX_INFLIGHT_HANDSHAKES":   "lots",
		"QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE": "0",
		"QUICKRELAY_REGISTER_BURST":            "-1",
		"QUICKRELAY_REGISTER_REFILL":           "10",
		"QUICKRELAY_MAX_PENDING":               "1.5",
		"QUICKRELAY_MAX_AUTH_FAILURES":         "ten",
		"QUICKRELAY_HEARTBEAT_INTERVAL":        "fast",
		"QUICKRELAY_HEARTBEAT_TIMEOUT":         "10",
	} {
		if _, err := defaultLimits(func(k string) string {
			if k == key {
				return value
			}
			return ""
		}); err == nil {
			t.Fatalf("%s=%q was accepted", key, value)
		}
	}
}

// TestRateLimitWarning pins the startup disclosure of the collapsed-key risk:
// an empty trusted header must warn, a configured one must stay quiet.
func TestRateLimitWarning(t *testing.T) {
	w := rateLimitWarning("")
	if w == "" {
		t.Fatal("empty trusted-proxy header produced no warning")
	}
	if !strings.Contains(w, "trusted-proxy-header") {
		t.Fatalf("warning does not name the setting to change: %q", w)
	}
	if got := rateLimitWarning("X-Forwarded-For"); got != "" {
		t.Fatalf("configured trusted header still warned: %q", got)
	}
}

// TestServerLimitsValidate pins the flag-side guard: an explicit zero or
// negative flag must fail startup instead of silently selecting the default.
func TestServerLimitsValidate(t *testing.T) {
	base := serverLimits{
		sessionTTL:             time.Second,
		tokenTTL:               time.Second,
		codeTTL:                time.Second,
		handshakeTimeout:       time.Second,
		maxInflightHandshakes:  1,
		maxHandshakesPerSource: 1,
		registerBurst:          1,
		registerRefill:         time.Second,
		maxPending:             1,
		maxAuthFailures:        1,
		heartbeatInterval:      time.Second,
		heartbeatTimeout:       time.Second,
	}
	if err := base.validate(); err != nil {
		t.Fatalf("positive limits rejected: %v", err)
	}
	for i, zero := range []func(*serverLimits){
		func(l *serverLimits) { l.sessionTTL = 0 },
		func(l *serverLimits) { l.sessionTTL = -time.Second },
		func(l *serverLimits) { l.tokenTTL = 0 },
		func(l *serverLimits) { l.tokenTTL = -time.Second },
		func(l *serverLimits) { l.codeTTL = 0 },
		func(l *serverLimits) { l.codeTTL = -time.Second },
		func(l *serverLimits) { l.handshakeTimeout = 0 },
		func(l *serverLimits) { l.maxInflightHandshakes = 0 },
		func(l *serverLimits) { l.maxHandshakesPerSource = -1 },
		func(l *serverLimits) { l.registerBurst = 0 },
		func(l *serverLimits) { l.registerRefill = 0 },
		func(l *serverLimits) { l.maxPending = 0 },
		func(l *serverLimits) { l.maxAuthFailures = 0 },
		func(l *serverLimits) { l.heartbeatInterval = 0 },
		func(l *serverLimits) { l.heartbeatTimeout = -1 },
	} {
		l := base
		zero(&l)
		if err := l.validate(); err == nil {
			t.Fatalf("limit variant %d was accepted at zero/negative", i)
		}
	}
}

// TestResolveLimitsExplicitFlagBeatsMalformedEnv pins the configuration
// precedence: an explicitly given flag wins outright and its environment
// variable is not even parsed, while non-explicit fields take the environment
// and a malformed variable still fails startup when it is actually used.
func TestResolveLimitsExplicitFlagBeatsMalformedEnv(t *testing.T) {
	flagValues := serverLimits{
		handshakeTimeout:       time.Minute,
		maxInflightHandshakes:  7,
		maxHandshakesPerSource: 8,
		registerBurst:          9,
		registerRefill:         time.Minute,
		maxPending:             11,
		maxAuthFailures:        12,
		heartbeatInterval:      time.Minute,
		heartbeatTimeout:       20 * time.Second,
	}
	env := func(key string) string {
		switch key {
		case "QUICKRELAY_MAX_PENDING":
			return "not-a-number"
		case "QUICKRELAY_REGISTER_BURST":
			return "40"
		}
		return ""
	}

	got, err := resolveLimits(flagValues, map[string]bool{"max-pending": true}, env)
	if err != nil {
		t.Fatalf("explicit flag was blocked by a malformed env: %v", err)
	}
	if got.maxPending != 11 {
		t.Fatalf("explicit --max-pending resolved to %d, want the flag value 11", got.maxPending)
	}
	if got.registerBurst != 40 {
		t.Fatalf("non-explicit register burst resolved to %d, want the env value 40", got.registerBurst)
	}

	// A valid env is still overridden by the explicit flag.
	got, err = resolveLimits(flagValues, map[string]bool{"max-pending": true}, func(key string) string {
		if key == "QUICKRELAY_MAX_PENDING" {
			return "50"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("resolveLimits: %v", err)
	}
	if got.maxPending != 11 {
		t.Fatalf("explicit flag resolved to %d, want 11 even with env=50", got.maxPending)
	}

	// Without the explicit flag, the malformed variable must fail startup.
	if _, err := resolveLimits(flagValues, nil, env); err == nil {
		t.Fatal("malformed environment value was accepted when no flag was given")
	}
}

// TestTrustedProxyNotice pins the second startup disclosure: a configured
// trusted header gets an info line that the edge must overwrite it.
func TestTrustedProxyNotice(t *testing.T) {
	n := trustedProxyNotice("X-Forwarded-For")
	if n == "" {
		t.Fatal("configured trusted header produced no notice")
	}
	for _, want := range []string{"X-Forwarded-For", "覆盖"} {
		if !strings.Contains(n, want) {
			t.Fatalf("notice does not mention %q: %q", want, n)
		}
	}
	if got := trustedProxyNotice(""); got != "" {
		t.Fatalf("empty trusted header produced the info notice: %q", got)
	}
}

// TestLimitsWiring checks the resolved values reach the store and handler
// configurations; dropping a field here is otherwise invisible until a live
// deployment behaves differently from its configuration.
func TestLimitsWiring(t *testing.T) {
	env := map[string]string{
		"QUICKRELAY_HANDSHAKE_TIMEOUT":         "45s",
		"QUICKRELAY_MAX_INFLIGHT_HANDSHAKES":   "21",
		"QUICKRELAY_MAX_HANDSHAKES_PER_SOURCE": "4",
		"QUICKRELAY_REGISTER_BURST":            "6",
		"QUICKRELAY_REGISTER_REFILL":           "7s",
		"QUICKRELAY_MAX_PENDING":               "31",
		"QUICKRELAY_MAX_AUTH_FAILURES":         "5",
		"QUICKRELAY_HEARTBEAT_INTERVAL":        "45s",
		"QUICKRELAY_HEARTBEAT_TIMEOUT":         "12s",
	}
	limits, err := defaultLimits(func(key string) string { return env[key] })
	if err != nil {
		t.Fatalf("defaultLimits: %v", err)
	}
	cfg := newRelayConfig(time.Minute, 2*time.Minute, 3*time.Minute, "https://relay.example.test", limits, nil)
	if cfg.SessionTTL != time.Minute || cfg.TokenTTL != 2*time.Minute || cfg.CodeTTL != 3*time.Minute {
		t.Fatalf("TTLs not wired through: %+v", cfg)
	}
	if cfg.MaxPending != 31 || cfg.RegisterBurst != 6 || cfg.RegisterRefill != 7*time.Second {
		t.Fatalf("store limits not wired through: %+v", cfg)
	}
	ws := handlerConfig(nil, "X-Forwarded-For", limits)
	if ws.TrustedProxyHeader != "X-Forwarded-For" {
		t.Fatalf("trusted header not wired through: %q", ws.TrustedProxyHeader)
	}
	if ws.HandshakeTimeout != 45*time.Second || ws.MaxInflightHandshakes != 21 ||
		ws.MaxHandshakesPerSource != 4 || ws.MaxAuthFailures != 5 {
		t.Fatalf("handler limits not wired through: %+v", ws)
	}
	if ws.HeartbeatInterval != 45*time.Second || ws.HeartbeatTimeout != 12*time.Second {
		t.Fatalf("handler heartbeat limits not wired through: %+v", ws)
	}
}

// TestStartupRateLimitNotice pins which startup disclosure is selected: the
// collapsed-key warning for an empty header, the must-overwrite info note for
// a configured one.
func TestStartupRateLimitNotice(t *testing.T) {
	w := startupRateLimitNotice("")
	if !strings.Contains(w, "警告：") || !strings.Contains(w, "trusted-proxy-header") {
		t.Fatalf("empty header notice = %q, want the collapsed-key warning naming the setting", w)
	}
	n := startupRateLimitNotice("X-Forwarded-For")
	if !strings.Contains(n, "提示：") || !strings.Contains(n, "X-Forwarded-For") || !strings.Contains(n, "覆盖") {
		t.Fatalf("configured header notice = %q, want the info note about edge overwrite", n)
	}
}

// TestStartupLoggerPrintsNotice pins the constructor main() uses: it builds
// the logger and writes the startup disclosure, so dropping the notice from
// the startup path turns the suite red even though the helpers still work.
func TestStartupLoggerPrintsNotice(t *testing.T) {
	var buf bytes.Buffer
	logger := startupLogger("", &buf)
	if logger == nil {
		t.Fatal("startupLogger returned nil")
	}
	if !strings.Contains(buf.String(), "警告：") {
		t.Fatalf("empty trusted header logged %q, want the warning", buf.String())
	}
	buf.Reset()
	if logger := startupLogger("X-Forwarded-For", &buf); logger == nil {
		t.Fatal("startupLogger returned nil for a configured header")
	}
	if !strings.Contains(buf.String(), "提示：") || !strings.Contains(buf.String(), "X-Forwarded-For") {
		t.Fatalf("configured trusted header logged %q, want the info note", buf.String())
	}
}

// shutdownGate wraps the real audit log and holds a handler inside selected
// audit writes, so a test can observe shutdown waiting for the handler before
// the audit file closes.
type shutdownGate struct {
	relay.AuditWriter
	startEntered   chan struct{}
	startRelease   chan struct{}
	unknownEntered chan struct{}
	unknownRelease chan struct{}
	startOnce      sync.Once
	unknownOnce    sync.Once
}

func (g *shutdownGate) RecordCommandStart(sessionID string, payload json.RawMessage) error {
	g.startOnce.Do(func() { close(g.startEntered) })
	<-g.startRelease
	return g.AuditWriter.RecordCommandStart(sessionID, payload)
}

func (g *shutdownGate) RecordCommandUnknown(sessionID string, commandID uint64) error {
	g.unknownOnce.Do(func() { close(g.unknownEntered) })
	<-g.unknownRelease
	return g.AuditWriter.RecordCommandUnknown(sessionID, commandID)
}

// newShutdownAuditRig starts a relay server with a real audit log behind a
// shutdownGate, registers a pending host and sends one command start. It
// returns once the handler is blocked inside the start audit write.
func newShutdownAuditRig(t *testing.T) (*shutdownGate, *console.AuditLog, string, *relay.Store, *http.Server, *relay.Handler) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := console.OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	st := relay.NewStore(relay.Config{
		SessionTTL:     time.Minute,
		TokenTTL:       time.Minute,
		ExternalURL:    "https://relay.example.test",
		OnSessionEvent: audit.OnSessionEvent,
	})
	t.Cleanup(st.Stop)
	audit.SetStore(st)
	gate := &shutdownGate{
		AuditWriter:    audit,
		startEntered:   make(chan struct{}),
		startRelease:   make(chan struct{}),
		unknownEntered: make(chan struct{}),
		unknownRelease: make(chan struct{}),
	}
	mux, wsHandler := relay.NewHandlerConfigWithHandler(st, relay.HandlerConfig{Audit: gate})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://"+ln.Addr().String()+"/ws/host", nil)
	if err != nil {
		t.Fatalf("dial host: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close(websocket.StatusNormalClosure, "") })
	fc := proto.NewFrameConn(ws)
	write := func(typ string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %s: %v", typ, err)
		}
		if err := fc.WriteFrame(context.Background(), proto.Frame{Type: typ, JSON: raw}); err != nil {
			t.Fatalf("write %s: %v", typ, err)
		}
	}
	write(proto.FrameHello, map[string]string{
		"hostname": "PC-TEST", "os": "windows", "arch": "amd64", "version": "test",
		"host_pubkey": "ssh-ed25519 AAAA host",
	})
	write(proto.FrameCmd, map[string]any{"phase": "start", "id": 1, "text": "echo hi"})
	select {
	case <-gate.startEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler never reached the start audit write")
	}
	return gate, audit, path, st, srv, wsHandler
}

// TestShutdownWaitsForInFlightHandlerAudit covers the audit.Close race: a
// handler that is still settling an audit record (here a start that raced the
// close, followed by its unknown settlement) must finish before shutdown
// returns, because main closes the audit file immediately afterwards.
func TestShutdownWaitsForInFlightHandlerAudit(t *testing.T) {
	gate, audit, path, st, srv, wsHandler := newShutdownAuditRig(t)

	shutdownDone := make(chan struct{})
	go func() {
		shutdown(context.Background(), srv, st, wsHandler, nil, "relay-shutdown")
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
		t.Fatal("shutdown returned while the handler's start audit write was blocked")
	case <-time.After(100 * time.Millisecond):
	}

	// Let the start finish: the session is already closed, so the handler
	// settles it as unknown. That write is blocked too.
	close(gate.startRelease)
	select {
	case <-gate.unknownEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler never entered the unknown settlement")
	}
	select {
	case <-shutdownDone:
		t.Fatal("shutdown returned while the handler was still settling the unknown record")
	case <-time.After(100 * time.Millisecond):
	}

	close(gate.unknownRelease)
	select {
	case <-shutdownDone:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return after the handler finished")
	}
	if err := audit.Close(); err != nil {
		t.Fatalf("close audit: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(raw), `"kind":"command-result"`) || !strings.Contains(string(raw), `"status":"unknown"`) {
		t.Fatalf("handler's unknown settlement was not written before the audit file closed:\n%s", raw)
	}
}

// TestShutdownLogsHandlersThatDoNotDrain covers the timeout side: when a
// handler is still running after the drain budget, shutdown says so instead of
// closing the audit file silently.
func TestShutdownLogsHandlersThatDoNotDrain(t *testing.T) {
	old := handlerDrainTimeout
	handlerDrainTimeout = 50 * time.Millisecond
	t.Cleanup(func() { handlerDrainTimeout = old })

	gate, _, _, st, srv, wsHandler := newShutdownAuditRig(t)
	var logs bytes.Buffer
	logger := log.New(&logs, "", 0)

	shutdownDone := make(chan struct{})
	go func() {
		shutdown(context.Background(), srv, st, wsHandler, logger, "relay-shutdown")
		close(shutdownDone)
	}()
	// The start write is still blocked: release it so the handler moves on to
	// the blocked unknown settlement, which is the state that outlives the
	// drain budget.
	close(gate.startRelease)
	select {
	case <-gate.unknownEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler never entered the unknown settlement")
	}
	select {
	case <-shutdownDone:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not return after the handler drain timed out")
	}
	if !strings.Contains(logs.String(), "still running") {
		t.Fatalf("shutdown did not log the unfinished handler: %q", logs.String())
	}
	close(gate.unknownRelease)
}

// TestShutdownAbortsIdleHandshake covers pre-session connections: an upgraded
// WebSocket that never sends its first frame must not hold a handler goroutine
// until the handshake timeout, so shutdown aborts it and the handler drain
// completes promptly.
func TestShutdownAbortsIdleHandshake(t *testing.T) {
	st := relay.NewStore(relay.Config{
		SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test",
	})
	t.Cleanup(st.Stop)
	mux, wsHandler := relay.NewHandlerConfigWithHandler(st, relay.HandlerConfig{HandshakeTimeout: time.Hour})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://"+ln.Addr().String()+"/ws/host", nil)
	if err != nil {
		t.Fatalf("dial host: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")

	deadline := time.Now().Add(2 * time.Second)
	for wsHandler.ActiveHandlers() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := wsHandler.ActiveHandlers(); got != 1 {
		t.Fatalf("active handlers = %d, want 1 while the handshake is idle", got)
	}

	shutdownDone := make(chan struct{})
	go func() {
		shutdown(context.Background(), srv, st, wsHandler, nil, "relay-shutdown")
		close(shutdownDone)
	}()
	// The budget here is generous on purpose. What this test checks is that
	// the idle connection is aborted - the handler count below - not how long
	// the shutdown's own close handshake takes: the peer never answers the
	// close frame, so the graceful websocket close can sit on its 5-second
	// ceiling, and a 2-second budget turned that into an intermittent
	// failure on a loaded Windows runner. A regression (the idle handshake
	// not being aborted) still fails this test: the shutdown would return
	// only after the 5-second drain budget with the handler still running.
	select {
	case <-shutdownDone:
	case <-time.After(15 * time.Second):
		t.Fatal("shutdown waited for the handshake timeout instead of aborting the idle connection")
	}
	if got := wsHandler.ActiveHandlers(); got != 0 {
		t.Fatalf("active handlers after shutdown = %d, want 0", got)
	}
	// The idle connection was closed by the relay (a close frame or EOF).
	readCtx, cancelRead := context.WithTimeout(context.Background(), time.Second)
	defer cancelRead()
	for {
		_, data, err := ws.Read(readCtx)
		if err != nil {
			break
		}
		var wf struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(data, &wf) == nil && wf.Type == proto.FrameClose {
			break
		}
	}
}

// TestHeartbeatFlagsRegistered pins the server-side heartbeat configuration:
// both flags exist, parse their durations, and default to the documented
// values the relay package exposes.
func TestHeartbeatFlagsRegistered(t *testing.T) {
	fs, opts := newServerFlagSet()
	if err := fs.Parse([]string{"--heartbeat-interval", "45s", "--heartbeat-timeout", "15s"}); err != nil {
		t.Fatalf("parse heartbeat flags: %v", err)
	}
	if opts.heartbeatInterval != 45*time.Second || opts.heartbeatTimeout != 15*time.Second {
		t.Fatalf("heartbeat flags parsed to %v/%v, want 45s/15s", opts.heartbeatInterval, opts.heartbeatTimeout)
	}
	_, defaults := newServerFlagSet()
	if defaults.heartbeatInterval != relay.DefaultHeartbeatInterval || defaults.heartbeatTimeout != relay.DefaultHeartbeatTimeout {
		t.Fatalf("heartbeat defaults = %v/%v, want %v/%v", defaults.heartbeatInterval, defaults.heartbeatTimeout,
			relay.DefaultHeartbeatInterval, relay.DefaultHeartbeatTimeout)
	}
}

// TestServerTTLFlagsRejectNonPositive pins the startup contract documented in
// the README: a --session-ttl / --token-ttl / --code-ttl that is zero or
// negative must fail validation instead of being silently replaced by the
// store's default. The flags go through the same mapping and validate() call
// main uses.
func TestServerTTLFlagsRejectNonPositive(t *testing.T) {
	for _, tc := range []struct {
		flag string
		val  string
	}{
		{"session-ttl", "0"}, {"session-ttl", "-1s"},
		{"token-ttl", "0"}, {"token-ttl", "-1s"},
		{"code-ttl", "0"}, {"code-ttl", "-1s"},
	} {
		fs, opts := newServerFlagSet()
		if err := fs.Parse([]string{"--" + tc.flag, tc.val}); err != nil {
			t.Fatalf("parse --%s %s: %v", tc.flag, tc.val, err)
		}
		limits, err := resolveLimits(serverLimitsFromOptions(opts), map[string]bool{tc.flag: true}, func(string) string { return "" })
		if err != nil {
			t.Fatalf("resolve --%s %s: %v", tc.flag, tc.val, err)
		}
		if err := limits.validate(); err == nil {
			t.Fatalf("--%s %s passed validate; zero/negative TTLs must fail startup", tc.flag, tc.val)
		}
	}

	// Legal values (explicit and default) still validate.
	for _, args := range [][]string{
		nil,
		{"--session-ttl", "45m", "--token-ttl", "2m", "--code-ttl", "5m"},
	} {
		fs, opts := newServerFlagSet()
		if err := fs.Parse(args); err != nil {
			t.Fatalf("parse %v: %v", args, err)
		}
		limits, err := resolveLimits(serverLimitsFromOptions(opts), nil, func(string) string { return "" })
		if err != nil {
			t.Fatalf("resolve %v: %v", args, err)
		}
		if err := limits.validate(); err != nil {
			t.Fatalf("flags %v rejected: %v", args, err)
		}
	}
}

// TestPortResolution pins the startup contract for the listen port: a
// malformed PORT must fail instead of silently falling back to 8080, and the
// effective port must be inside the TCP range whether it came from the flag
// default or an explicit --port.
func TestPortResolution(t *testing.T) {
	for _, raw := range []string{"abc", "-1", "0", "65536", "80x", " 8080", "1e3"} {
		if p, err := portFromEnv(func(string) string { return raw }, 8080); err == nil {
			t.Errorf("PORT=%q resolved to %d, want a startup error", raw, p)
		}
	}
	if p, err := portFromEnv(func(string) string { return "" }, 8080); err != nil || p != 8080 {
		t.Errorf("unset PORT = %d (%v), want the documented default 8080", p, err)
	}
	if p, err := portFromEnv(func(string) string { return "9090" }, 8080); err != nil || p != 9090 {
		t.Errorf("PORT=9090 = %d (%v), want 9090", p, err)
	}
	for _, port := range []int{0, -5, 65536, 70000} {
		if err := validatePort(port, "--port"); err == nil {
			t.Errorf("validatePort(%d) = nil, want an error", port)
		}
	}
	for _, port := range []int{1, 8080, 65535} {
		if err := validatePort(port, "--port"); err != nil {
			t.Errorf("validatePort(%d) = %v, want nil", port, err)
		}
	}
}

// TestNewServerFlagSetCapturesMalformedPortEnv pins that a bad PORT is
// reported through the options (so main can fail startup) while the flag
// default still falls back to 8080, which keeps an explicit --port working
// even with a stale malformed variable in the environment.
func TestNewServerFlagSetCapturesMalformedPortEnv(t *testing.T) {
	t.Setenv("PORT", "not-a-port")
	_, opts := newServerFlagSet()
	if opts.portEnvErr == nil {
		t.Fatal("malformed PORT did not produce a startup error")
	}
	if opts.port != 8080 {
		t.Fatalf("flag default with malformed PORT = %d, want 8080", opts.port)
	}
	t.Setenv("PORT", "9099")
	_, opts = newServerFlagSet()
	if opts.portEnvErr != nil || opts.port != 9099 {
		t.Fatalf("PORT=9099 resolved to %d (%v), want 9099 with no error", opts.port, opts.portEnvErr)
	}
}

// TestServeReportsListenFailure pins the exit-code path: a port that is
// already bound makes ListenAndServe fail, and serve must return that error
// (main turns it into exit code 1) instead of only logging it and stopping
// with exit 0.
func TestServeReportsListenFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer ln.Close()
	var logs bytes.Buffer
	server := newHTTPServer(ln.Addr().String(), http.NotFoundHandler())
	err = serve(context.Background(), server, log.New(&logs, "", 0))
	if err == nil {
		t.Fatal("serve returned nil for a port that is already bound")
	}
	if !strings.Contains(logs.String(), "http server error") {
		t.Fatalf("logs = %q, want the failure to stay visible in the log", logs.String())
	}
}

// TestServeReturnsNilOnCleanShutdown pins the other half: a normal stop
// (context canceled, then Shutdown) must not be reported as a failure.
func TestServeReturnsNilOnCleanShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	var logs bytes.Buffer
	server := newHTTPServer(addr, http.NotFoundHandler())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, server, log.New(&logs, "", 0)) }()
	// Readiness only: wait until the listener accepts a connection, then
	// cancel; the verdict (nil vs error) is read from the channel, not timed.
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server never started listening")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve = %v, want nil on a clean stop", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not return after the context was canceled")
	}
}

// TestServerHelpUsageIsChinese pins the server --help header and flag
// descriptions to Chinese, the same as host --help.
func TestServerHelpUsageIsChinese(t *testing.T) {
	fs, _ := newServerFlagSet()
	if fs.Usage == nil {
		t.Fatal("server FlagSet has no Usage function; -h would print the flag package's English header")
	}
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	fs.Usage()
	got := buf.String()
	if !strings.Contains(got, "用法: server") {
		t.Fatalf("server usage = %q, want a Chinese usage header", got)
	}
	for _, want := range []string{"明文 HTTP/WS 监听端口", "对外基地址", "持久化审计日志的目录"} {
		if !strings.Contains(got, want) {
			t.Fatalf("server --help missing Chinese flag description %q: %q", want, got)
		}
	}
}
