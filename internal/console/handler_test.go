package console

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/clientip"
	"github.com/MisonL/quickrelay/internal/relay"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type emptyAudit struct {
	sessions []AuditRecord
	commands map[string][]CmdRecord
	files    map[string][]FileRecord
}

func (a *emptyAudit) Sessions() []AuditRecord               { return a.sessions }
func (a *emptyAudit) Commands(sessionID string) []CmdRecord { return a.commands[sessionID] }
func (a *emptyAudit) Files(sessionID string) []FileRecord   { return a.files[sessionID] }

const consoleExternalURL = "https://relay.example.test"

// Synthetic admin credential for unit tests; it is not used by any deployment.
const testConsolePassword = "test-only-synthetic-credential"

type consoleRig struct {
	srv   *httptest.Server
	store *relay.Store
	clock *fakeClock
	logs  *bytes.Buffer
	mux   *Mux
	audit *emptyAudit
}

func newConsoleRig(t *testing.T) *consoleRig {
	t.Helper()
	clock := newFakeClock()
	return newConsoleRigWith(t, clock, AuthConfig{Password: testConsolePassword, Now: clock.Now})
}

func newConsoleRigWith(t *testing.T, clock *fakeClock, auth AuthConfig) *consoleRig {
	t.Helper()
	return newConsoleRigServer(t, clock, auth, consoleExternalURL, false)
}

// newConsoleRigServer builds a console rig against a TLS (plain=false) or
// plain-HTTP httptest server. externalURL drives the cookie's Secure
// attribute, so the two schemes are exercised with a real login flow.
func newConsoleRigServer(t *testing.T, clock *fakeClock, auth AuthConfig, externalURL string, plain bool) *consoleRig {
	t.Helper()
	return newConsoleRigServerTokenTTL(t, clock, auth, externalURL, plain, time.Minute)
}

// newConsoleRigTokenTTL builds a console rig with a custom one-time link
// lifetime so page rendering can be checked against the configured value.
func newConsoleRigTokenTTL(t *testing.T, tokenTTL time.Duration) *consoleRig {
	t.Helper()
	return newConsoleRigTTLs(t, time.Hour, tokenTTL)
}

// newConsoleRigTTLs builds a console rig with explicit session and token TTLs.
func newConsoleRigTTLs(t *testing.T, sessionTTL, tokenTTL time.Duration) *consoleRig {
	t.Helper()
	clock := newFakeClock()
	st := relay.NewStore(relay.Config{
		SessionTTL:    sessionTTL,
		TokenTTL:      tokenTTL,
		ExternalURL:   consoleExternalURL,
		RegisterBurst: 100,
		Now:           clock.Now,
	})
	audit := &emptyAudit{commands: make(map[string][]CmdRecord)}
	m := NewMux(st, audit, AuthConfig{Password: testConsolePassword, Now: clock.Now})
	var logs bytes.Buffer
	m.SetLogger(log.New(&logs, "", 0))
	srv := httptest.NewTLSServer(m)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return &consoleRig{srv: srv, store: st, clock: clock, logs: &logs, mux: m, audit: audit}
}

func newConsoleRigServerTokenTTL(t *testing.T, clock *fakeClock, auth AuthConfig, externalURL string, plain bool, tokenTTL time.Duration) *consoleRig {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:    time.Minute,
		TokenTTL:      tokenTTL,
		ExternalURL:   externalURL,
		RegisterBurst: 100,
		Now:           clock.Now,
	})
	audit := &emptyAudit{commands: make(map[string][]CmdRecord)}
	m := NewMux(st, audit, auth)
	var logs bytes.Buffer
	m.SetLogger(log.New(&logs, "", 0))
	var srv *httptest.Server
	if plain {
		srv = httptest.NewServer(m)
	} else {
		srv = httptest.NewTLSServer(m)
	}
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return &consoleRig{srv: srv, store: st, clock: clock, logs: &logs, mux: m, audit: audit}
}

func (r *consoleRig) client(t *testing.T) *http.Client {
	t.Helper()
	client := r.srv.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	return client
}

// postForm submits an authenticated-or-not form with a same-origin header.
func postForm(t *testing.T, client *http.Client, base, path string, values url.Values, origin string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(raw)
}

// assertLinkBlock checks that a successful approve/reissue response renders the
// one-time link in the link section, not as an error paragraph.
func assertLinkBlock(t *testing.T, page, link string) {
	t.Helper()
	if !strings.Contains(page, "一次性远程链接") {
		t.Fatalf("page missing one-time link section:\n%s", redactedPage(page))
	}
	if !strings.Contains(page, "<code>"+link+"</code>") {
		t.Fatalf("page missing link inside <code> block")
	}
	if strings.Contains(page, `class="error"`) {
		t.Fatalf("one-time link rendered as an error paragraph")
	}
}

func login(t *testing.T, r *consoleRig, client *http.Client) {
	t.Helper()
	resp := postForm(t, client, r.srv.URL, "/login", url.Values{"password": {testConsolePassword}}, r.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", resp.StatusCode)
	}
}

func TestUnauthenticatedConsoleRedirectsToLogin(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	resp, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestUnauthenticatedApproveRejected(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC-X", HostPubkey: "ssh-ed25519 AAAA test", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	client := rig.client(t)
	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated approve status = %d, want 401", resp.StatusCode)
	}
	got, _ := rig.store.Get(sess.ID)
	if got.State != relay.StatePending {
		t.Fatalf("state = %q after rejected approve", got.State)
	}
}

func TestLoginFailureBudgetAndSpoofedProxyHeader(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)

	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest(http.MethodPost, rig.srv.URL+"/login", strings.NewReader("password=wrong"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", rig.srv.URL)
		req.Header.Set("X-Forwarded-For", "203.0.113."+string(rune('0'+i)))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("wrong login %d: %v", i, err)
		}
		body(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong login %d status = %d, want 401", i, resp.StatusCode)
		}
	}

	// Source budget exhausted: a correct password is refused with backoff,
	// and spoofed X-Forwarded-For values do not create new budgets.
	resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {testConsolePassword}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("login during backoff status = %d, want 429", resp.StatusCode)
	}

	rig.clock.Advance(10 * time.Minute)
	login(t, rig, client)
}

func TestLoginWrongPassword(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {"wrong"}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", resp.StatusCode)
	}
}

// findCookie returns the Set-Cookie named name, parsed by net/http, or fails.
func findCookie(t *testing.T, resp *http.Response, name string) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("response carries no %q cookie", name)
	return nil
}

// plainHostClient dials the plain rig's listener while keeping the request URL
// host intact, so the cookie jar applies real browser rules. It avoids
// localhost on purpose: net/http/cookiejar treats localhost as a secure
// origin over http and would send a Secure cookie anyway, masking the defect.
func plainHostClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	addr := strings.TrimPrefix(srv.URL, "http://")
	dialer := &net.Dialer{}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	t.Cleanup(client.CloseIdleConnections)
	return client
}

// TestLoginCookieSetsSecureOnHTTPSExternalURL pins the Secure attribute for
// console deployments whose external URL is HTTPS.
func TestLoginCookieSetsSecureOnHTTPSExternalURL(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {testConsolePassword}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", resp.StatusCode)
	}
	cookie := findCookie(t, resp, sessionCookieName)
	if !cookie.Secure {
		t.Fatal("HTTPS external URL: session cookie lacks the Secure attribute")
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie flags = HttpOnly %v SameSite %v, want true/strict", cookie.HttpOnly, cookie.SameSite)
	}
}

// TestLoginCookieOmitsSecureOnHTTPExternalURL reproduces the LAN/no-TLS
// deployment: a Secure cookie is never sent back over http://, so POST /login
// redirects to /console, which redirects straight back to /login. SameSite
// and HttpOnly stay on; only Secure follows the scheme.
func TestLoginCookieOmitsSecureOnHTTPExternalURL(t *testing.T) {
	const externalURL = "http://console.corp.test"
	rig := newConsoleRigServer(t, newFakeClock(), AuthConfig{Password: testConsolePassword}, externalURL, true)
	client := plainHostClient(t, rig.srv)

	resp := postForm(t, client, externalURL, "/login", url.Values{"password": {testConsolePassword}}, externalURL)
	body(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", resp.StatusCode)
	}
	cookie := findCookie(t, resp, sessionCookieName)
	if cookie.Secure {
		t.Fatal("plain-HTTP external URL: session cookie carries Secure, so the browser would never send it back")
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie flags = HttpOnly %v SameSite %v, want true/strict", cookie.HttpOnly, cookie.SameSite)
	}

	page, err := client.Get(externalURL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	body(t, page)
	if page.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /console over http = %d, want 200", page.StatusCode)
	}
}

// TestLogoutClearsCookieOverPlainHTTP pins the logout clearing cookie to the
// login cookie's scheme-dependent flags. A browser rejects a Secure cookie
// from an insecure origin, so a hardcoded Secure would leave the session
// alive over plain HTTP even though the handler redirects to /login.
func TestLogoutClearsCookieOverPlainHTTP(t *testing.T) {
	const externalURL = "http://console.corp.test"
	rig := newConsoleRigServer(t, newFakeClock(), AuthConfig{Password: testConsolePassword}, externalURL, true)
	client := plainHostClient(t, rig.srv)

	loginResp := postForm(t, client, externalURL, "/login", url.Values{"password": {testConsolePassword}}, externalURL)
	body(t, loginResp)
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", loginResp.StatusCode)
	}

	resp := postForm(t, client, externalURL, "/console/logout", nil, externalURL)
	body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status = %d, want 303", resp.StatusCode)
	}
	cleared := findCookie(t, resp, sessionCookieName)
	if cleared.Secure {
		t.Fatal("plain-HTTP logout: clearing cookie carries Secure, so the browser keeps the session")
	}
	if !cleared.HttpOnly {
		t.Fatal("logout clearing cookie is missing HttpOnly")
	}
	if cleared.SameSite != http.SameSiteStrictMode {
		t.Fatalf("logout clearing cookie SameSite = %v, want Strict", cleared.SameSite)
	}
	if cleared.MaxAge >= 0 {
		t.Fatalf("logout clearing cookie MaxAge = %d, want negative", cleared.MaxAge)
	}
	if cleared.Value != "" {
		t.Fatalf("logout clearing cookie Value = %q, want empty", cleared.Value)
	}

	page, err := client.Get(externalURL + "/console")
	if err != nil {
		t.Fatalf("GET /console after logout: %v", err)
	}
	body(t, page)
	if page.StatusCode != http.StatusFound || page.Header.Get("Location") != "/login" {
		t.Fatalf("GET /console after logout = %d location=%q, want 302 /login", page.StatusCode, page.Header.Get("Location"))
	}
}

// TestConsoleSecurityHeaders pins the headers every rendered page carries.
// HSTS follows the external URL's scheme; the inline stylesheet the pages use
// must stay allowed by the policy.
func TestConsoleSecurityHeaders(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	resp, err := client.Get(rig.srv.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != consoleCSP {
		t.Fatalf("Content-Security-Policy = %q, want %q", got, consoleCSP)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != consoleHSTS {
		t.Fatalf("Strict-Transport-Security = %q, want %q", got, consoleHSTS)
	}
	if !strings.Contains(page, "<style>") || !strings.Contains(page, "管理员口令") {
		t.Fatalf("login page did not render its inline stylesheet and form")
	}

	// The outer headers belong to every console response, not only rendered
	// pages: redirects, auth failures, 404s and 413s carry nosniff and HSTS,
	// while CSP and X-Frame-Options remain page-only.
	outerHeaders := func(label string, resp *http.Response) {
		t.Helper()
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s: X-Content-Type-Options = %q, want nosniff", label, got)
		}
		if got := resp.Header.Get("Strict-Transport-Security"); got != consoleHSTS {
			t.Fatalf("%s: Strict-Transport-Security = %q, want %q", label, got, consoleHSTS)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != "" {
			t.Fatalf("%s: non-page response carries CSP %q", label, got)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "" {
			t.Fatalf("%s: non-page response carries X-Frame-Options %q", label, got)
		}
	}

	anon := rig.client(t)
	redirect, err := anon.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console unauthenticated: %v", err)
	}
	body(t, redirect)
	if redirect.StatusCode != http.StatusFound {
		t.Fatalf("unauthenticated /console status = %d, want 302", redirect.StatusCode)
	}
	outerHeaders("302 redirect", redirect)

	unauth := postForm(t, anon, rig.srv.URL, "/console/logout", nil, rig.srv.URL)
	body(t, unauth)
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated logout status = %d, want 401", unauth.StatusCode)
	}
	outerHeaders("401 unauthorized", unauth)

	notFound, err := anon.Get(rig.srv.URL + "/no-such-page")
	if err != nil {
		t.Fatalf("GET missing page: %v", err)
	}
	body(t, notFound)
	if notFound.StatusCode != http.StatusNotFound {
		t.Fatalf("missing page status = %d, want 404", notFound.StatusCode)
	}
	outerHeaders("404 not found", notFound)

	huge := strings.Repeat("a", 128<<10)
	tooLarge := postForm(t, anon, rig.srv.URL, "/login", url.Values{"password": {huge}}, rig.srv.URL)
	body(t, tooLarge)
	if tooLarge.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login body status = %d, want 413", tooLarge.StatusCode)
	}
	outerHeaders("413 too large", tooLarge)

	// A plain-HTTP LAN deployment must not be pinned to HSTS.
	plainRig := newConsoleRigServer(t, newFakeClock(), AuthConfig{Password: testConsolePassword}, "http://console.corp.test", true)
	plainClient := plainHostClient(t, plainRig.srv)
	plainResp, err := plainClient.Get("http://console.corp.test/login")
	if err != nil {
		t.Fatalf("GET plain /login: %v", err)
	}
	plainPage := body(t, plainResp)
	if plainResp.StatusCode != http.StatusOK {
		t.Fatalf("plain GET /login status = %d, want 200", plainResp.StatusCode)
	}
	if got := plainResp.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain-HTTP page carries HSTS %q, pinning a browser to TLS", got)
	}
	if got := plainResp.Header.Get("Content-Security-Policy"); got != consoleCSP {
		t.Fatalf("plain page Content-Security-Policy = %q, want %q", got, consoleCSP)
	}
	if !strings.Contains(plainPage, "<style>") {
		t.Fatalf("plain page did not render its inline stylesheet")
	}
	plainRedirect, err := plainClient.Get("http://console.corp.test/console")
	if err != nil {
		t.Fatalf("GET plain /console: %v", err)
	}
	body(t, plainRedirect)
	if plainRedirect.StatusCode != http.StatusFound {
		t.Fatalf("plain unauthenticated /console status = %d, want 302", plainRedirect.StatusCode)
	}
	if got := plainRedirect.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain-HTTP redirect carries HSTS %q", got)
	}
	if got := plainRedirect.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("plain redirect X-Content-Type-Options = %q, want nosniff", got)
	}
}

// TestOversizedFormBodyRejected covers the request-body cap with a fixed
// 128 KiB body: well over the 64 KiB limit, but small enough that a relaxed
// cap fails the test instead of quietly lifting the threshold along with it.
func TestOversizedFormBodyRejected(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	huge := strings.Repeat("a", 128<<10)
	resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {huge}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized login body status = %d, want 413", resp.StatusCode)
	}
}

func TestApproveFlowWithPairingCode(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC-CONSOLE", OS: "windows", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA host", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	client := rig.client(t)
	login(t, rig, client)

	resp, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "PC-CONSOLE") {
		t.Fatalf("console page missing pending session (%s)", redactedPage(page))
	}
	if strings.Contains(page, sess.Code) {
		t.Fatalf("console page leaked the pending pairing code")
	}
	if !strings.Contains(page, "请向用户索取其窗口上的配对码") {
		t.Fatalf("console page does not tell the operator to ask the user for the code")
	}

	// Wrong code is rejected and the session stays pending.
	resp = postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {"WRNG-00"}}, rig.srv.URL)
	badPage := body(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(badPage, "配对码错误") {
		t.Fatalf("wrong code approve status=%d", resp.StatusCode)
	}
	if !strings.Contains(badPage, `class="error"`) {
		t.Fatalf("wrong code page does not style the message as an error")
	}
	if strings.Contains(badPage, sess.Code) {
		t.Fatalf("wrong code page leaked the pairing code")
	}
	if strings.Contains(badPage, "一次性远程链接") || strings.Contains(badPage, "/#token=") {
		t.Fatalf("wrong code page shows a one-time link")
	}
	assertNoStoreHeaders(t, "wrong code page", resp)
	if got, _ := rig.store.Get(sess.ID); got.State != relay.StatePending {
		t.Fatalf("state after wrong code = %q", got.State)
	}

	resp = postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	goodPage := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d", resp.StatusCode)
	}
	if strings.Contains(goodPage, sess.Code) {
		t.Fatalf("approve page leaked the pairing code")
	}
	assertNoStoreHeaders(t, "approve page", resp)
	re := regexp.MustCompile(regexp.QuoteMeta(consoleExternalURL) + `/#token=([A-Za-z0-9_-]+)`)
	m := re.FindStringSubmatch(goodPage)
	if m == nil {
		t.Fatalf("approve page has no display link")
	}
	token := m[1]
	assertLinkBlock(t, goodPage, consoleExternalURL+"/#token="+token)
	if strings.Contains(rig.logs.String(), token) {
		t.Fatalf("console log leaks the token")
	}

	// The approved session appears in the approved section and can be
	// re-issued; the old token then fails.
	resp, err = client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("console reload: %v", err)
	}
	page = body(t, resp)
	if !strings.Contains(page, "/console/reissue") {
		t.Fatalf("approved section missing reissue form")
	}
	if strings.Contains(page, sess.Code) {
		t.Fatalf("approved section leaked the pairing code")
	}
	if strings.Contains(page, "onsubmit") {
		t.Fatalf("console page relies on an inline script handler")
	}

	beforeReissue, _ := rig.store.Get(sess.ID)
	// First POST renders the no-script confirmation page; the link is not
	// revoked until the second POST to /console/reissue/confirm.
	resp = postForm(t, client, rig.srv.URL, "/console/reissue", url.Values{"session_id": {sess.ID}}, rig.srv.URL)
	confirmPage := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reissue confirm page status = %d", resp.StatusCode)
	}
	if strings.Contains(confirmPage, sess.Code) {
		t.Fatalf("reissue confirm page leaked the pairing code")
	}
	assertNoStoreHeaders(t, "reissue confirm page", resp)
	if got := resp.Header.Get("Content-Security-Policy"); got != consoleCSP {
		t.Fatalf("reissue confirm page CSP = %q, want %q", got, consoleCSP)
	}
	if strings.Contains(confirmPage, "onsubmit") || strings.Contains(confirmPage, "onclick") {
		t.Fatalf("reissue confirm page relies on inline script handlers")
	}
	if !strings.Contains(confirmPage, "重签会使旧链接立即失效") || !strings.Contains(confirmPage, "/console/reissue/confirm") {
		t.Fatalf("reissue confirm page missing the warning or confirm form")
	}
	if re.FindStringSubmatch(confirmPage) != nil {
		t.Fatalf("confirmation step already rendered a new link")
	}

	resp = postForm(t, client, rig.srv.URL, "/console/reissue/confirm", url.Values{"session_id": {sess.ID}}, rig.srv.URL)
	reissuePage := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reissue status = %d", resp.StatusCode)
	}
	if strings.Contains(reissuePage, sess.Code) {
		t.Fatalf("reissue page leaked the pairing code")
	}
	assertNoStoreHeaders(t, "reissue page", resp)
	if got := resp.Header.Get("Content-Security-Policy"); got != consoleCSP {
		t.Fatalf("reissue page CSP = %q, want %q", got, consoleCSP)
	}
	m2 := re.FindStringSubmatch(reissuePage)
	if m2 == nil || m2[1] == token {
		t.Fatalf("reissue did not produce a new link")
	}
	assertLinkBlock(t, reissuePage, consoleExternalURL+"/#token="+m2[1])
	afterReissue, _ := rig.store.Get(sess.ID)
	if !afterReissue.Deadline.Equal(beforeReissue.Deadline) {
		t.Fatalf("reissue moved the session deadline %v -> %v", beforeReissue.Deadline, afterReissue.Deadline)
	}
	if strings.Contains(rig.logs.String(), m2[1]) {
		t.Fatalf("console log leaks the reissued token")
	}
	if _, err := rig.store.ConsumeToken(token, "agent-key"); !errors.Is(err, relay.ErrTokenInvalid) {
		t.Fatalf("old token after reissue = %v, want ErrTokenInvalid", err)
	}
	if _, err := rig.store.ConsumeToken(m2[1], "agent-key"); err != nil {
		t.Fatalf("new token consume: %v", err)
	}
	resp, err = client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("console after activation: %v", err)
	}
	activePage := body(t, resp)
	if strings.Contains(activePage, sess.Code) {
		t.Fatalf("active section leaked the pairing code")
	}
}

func TestPostWithoutSameOriginRejected(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC", HostPubkey: "ssh-ed25519 AAAA host", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	client := rig.client(t)
	resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {testConsolePassword}}, "https://evil.example")
	body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin login status = %d, want 403", resp.StatusCode)
	}

	resp = postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {testConsolePassword}}, "")
	body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing-Origin login status = %d, want 403", resp.StatusCode)
	}

	login(t, rig, client)
	resp = postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, "https://evil.example")
	body(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin approve status = %d, want 403", resp.StatusCode)
	}
	if got, _ := rig.store.Get(sess.ID); got.State != relay.StatePending {
		t.Fatalf("state = %q after cross-origin approve", got.State)
	}
}

func TestForgedCookieRejected(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	req, _ := http.NewRequest(http.MethodGet, rig.srv.URL+"/console", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "forged-value.deadbeef"})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
		t.Fatalf("forged cookie status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestExpiredCookieRejected(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	login(t, rig, client)
	rig.clock.Advance(13 * time.Hour)
	resp, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expired cookie status = %d, want 302", resp.StatusCode)
	}
}

func TestAuditPageRenders(t *testing.T) {
	rig := newConsoleRig(t)
	rig.audit.sessions = []AuditRecord{{SessionID: "s1", Hostname: "PC", State: relay.StateClosed, CreatedAt: "2026-12-15T12:00:00Z"}}
	rig.audit.commands = map[string][]CmdRecord{"s1": {{SessionID: "s1", ID: 1, Text: "echo hi", Status: "unknown", At: "2026-12-15T12:00:01Z"}}}
	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "审计") || !strings.Contains(page, "结果未知") {
		t.Fatalf("audit page status=%d page_len=%d has_title=%v has_unknown=%v", resp.StatusCode, len(page), strings.Contains(page, "审计"), strings.Contains(page, "结果未知"))
	}
}

func TestConsoleAndAuditPagesLabelTimesUTC(t *testing.T) {
	rig := newConsoleRig(t)
	if _, err := rig.store.Register(relay.HostInfo{Hostname: "PC-UTC", HostPubkey: "ssh-ed25519 AAAA utc", RemoteIP: "127.0.0.1"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	rig.audit.sessions = []AuditRecord{{SessionID: "s1", Hostname: "PC", State: relay.StateClosed, CreatedAt: "2026-12-15T12:00:00Z"}}
	rig.audit.commands = map[string][]CmdRecord{"s1": {{SessionID: "s1", ID: 1, Text: "echo hi", Status: "completed", At: "2026-12-15T12:00:01Z"}}}

	client := rig.client(t)
	login(t, rig, client)

	resp, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET console: %v", err)
	}
	consolePage := body(t, resp)
	for _, want := range []string{"创建时间（UTC）", "2026-12-15 12:00:00 UTC"} {
		if !strings.Contains(consolePage, want) {
			t.Fatalf("console page missing %q", want)
		}
	}

	resp, err = client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	auditPage := body(t, resp)
	for _, want := range []string{"创建 2026-12-15 12:00:00 UTC", "时间（UTC）", "2026-12-15 12:00:01 UTC", "完成"} {
		if !strings.Contains(auditPage, want) {
			t.Fatalf("audit page missing %q", want)
		}
	}
	if strings.Contains(auditPage, ">completed<") || strings.Contains(auditPage, ">closed<") {
		t.Fatal("audit page still mixes English state labels")
	}
}

func TestAuditTimeFallbackDoesNotClaimUTC(t *testing.T) {
	if got := auditTime("2026-12-15T12:00:01Z"); got != "2026-12-15 12:00:01 UTC" {
		t.Fatalf("valid auditTime = %q", got)
	}
	got := auditTime("legacy-timestamp")
	if got != "legacy-timestamp（无法解析）" {
		t.Fatalf("fallback auditTime = %q, want the raw value plus a marker", got)
	}
	if strings.Contains(got, " UTC") {
		t.Fatalf("fallback auditTime claims UTC: %q", got)
	}
}

func TestAuditPageRunningCommandShowsDashExit(t *testing.T) {
	rig := newConsoleRig(t)
	rig.audit.sessions = []AuditRecord{{SessionID: "s1", Hostname: "PC", State: relay.StateActive, CreatedAt: "2026-12-15T12:00:00Z"}}
	rig.audit.commands = map[string][]CmdRecord{"s1": {{SessionID: "s1", ID: 1, Text: "echo running", Status: "running", At: "2026-12-15T12:00:01Z"}}}

	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	page := body(t, resp)
	if !strings.Contains(page, "</pre></td><td>执行中</td><td>-</td><td>-</td></tr>") {
		t.Fatal("running command row does not show a dash exit code and a dash note")
	}
}

func TestAuditPageCapsLongSessions(t *testing.T) {
	rig := newConsoleRig(t)
	rig.audit.sessions = []AuditRecord{{SessionID: "s1", Hostname: "PC", State: relay.StateClosed, CreatedAt: "2026-12-15T12:00:00Z"}}
	cmds := make([]CmdRecord, 0, auditRowLimit+5)
	for i := 0; i < auditRowLimit+5; i++ {
		cmds = append(cmds, CmdRecord{SessionID: "s1", ID: uint64(i + 1), Text: fmt.Sprintf("cmd-%03d", i), Status: "completed", At: "2026-12-15T12:00:01Z"})
	}
	rig.audit.commands = map[string][]CmdRecord{"s1": cmds}

	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	page := body(t, resp)
	if !strings.Contains(page, "cmd-204") {
		t.Fatal("audit page dropped the newest command")
	}
	if strings.Contains(page, "cmd-000") {
		t.Fatal("audit page still renders rows beyond the cap")
	}
	if !strings.Contains(page, "仅显示最近 200 条命令") {
		t.Fatal("audit page does not explain the row cap")
	}
}

func TestAuditLogStartIsDurable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute})
	defer st.Stop()
	audit, err := OpenAuditLog(path, st)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	payload := []byte(`{"phase":"start","id":1,"text":"echo hi"}`)
	if err := audit.RecordCommandStart("s1", payload); err != nil {
		t.Fatalf("RecordCommandStart: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(raw), `"kind":"command-start"`) || !strings.Contains(string(raw), `"text":"echo hi"`) {
		t.Fatalf("durable record missing kind/text (len=%d)", len(raw))
	}
	// An identical replay of the same request is the design's idempotent retry:
	// acknowledged, but no second record lands. Different content under the
	// same id is a conflict and stays refused.
	if err := audit.RecordCommandStart("s1", payload); err != nil {
		t.Fatalf("identical start replay: %v, want the idempotent ack", err)
	}
	if err := audit.RecordCommandStart("s1", []byte(`{"phase":"start","id":1,"text":"echo bye"}`)); err == nil {
		t.Fatal("same id with different content was accepted")
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit after replay: %v", err)
	}
	if n := strings.Count(string(raw), `"kind":"command-start"`); n != 1 {
		t.Fatalf("command-start lines = %d, want 1 (neither replay nor conflict adds one)", n)
	}
	audit.RecordCommandResult("s1", []byte(`{"phase":"result","id":1,"exit":0}`))
	audit.RecordCommandResult("s1", []byte(`{"phase":"result","id":1,"exit":0}`))
	if err := audit.RecordCommandResult("s1", []byte(`{"phase":"result","id":1,"exit":3}`)); err == nil {
		t.Fatal("conflicting result exit was acknowledged")
	}
	audit.Close()

	audit2, err := OpenAuditLog(path, st)
	if err != nil {
		t.Fatalf("reopen audit: %v", err)
	}
	defer audit2.Close()
	cmds := audit2.Commands("s1")
	if len(cmds) != 1 || cmds[0].Text != "echo hi" || cmds[0].Status != "completed" || cmds[0].Exit != 0 {
		t.Fatalf("reloaded commands = %+v", cmds)
	}
}

func TestAuditLogSyncFailureWithholdsStart(t *testing.T) {
	dir := t.TempDir()
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute})
	defer st.Stop()
	audit, err := OpenAuditLog(filepath.Join(dir, "audit.jsonl"), st)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	if err := audit.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := audit.RecordCommandStart("s1", []byte(`{"phase":"start","id":1,"text":"x"}`)); err == nil {
		t.Fatal("RecordCommandStart on a closed file returned nil, want error (no ack)")
	}
}

func TestLoginInflightVerificationBudget(t *testing.T) {
	clock := newFakeClock()
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	// Every failure below happens while the admitted verifications are still
	// blocked on release; t.Fatalf unwinds through this defer before the rig's
	// cleanup closes the server, so the blocked handlers cannot hold
	// httptest.Server.Close open and turn a failed assertion into a test
	// timeout that hides it.
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	rig := newConsoleRigWith(t, clock, AuthConfig{
		Now:         clock.Now,
		MaxInflight: 2,
		Verify: func(string) bool {
			entered <- struct{}{}
			<-release
			return true
		},
	})

	const attempts = 10
	base := *rig.srv.Client()
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &base
	codes := make(chan int, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {"x"}}, rig.srv.URL)
			body(t, resp)
			codes <- resp.StatusCode
		}()
	}

	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("verifications never entered")
		}
	}
	// The two slots are held open here, so every other attempt has to be
	// rejected while they are: wait for those rejections instead of giving
	// them a wall-clock window to arrive in. A request still waiting for a
	// slot cannot produce a response, so whatever comes back now is the
	// budget's verdict (under load the old 100ms sleep let a late request
	// find a freed slot after the release and turn into a redirect).
	throttled := 0
	for i := 0; i < attempts-2; i++ {
		select {
		case code := <-codes:
			if code != http.StatusTooManyRequests {
				t.Fatalf("a request beyond the budget got status %d, want %d", code, http.StatusTooManyRequests)
			}
			throttled++
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d excess attempts were rejected while the budget was full", throttled, attempts-2)
		}
	}
	unblock()

	redirects := 0
	for i := 0; i < 2; i++ {
		select {
		case code := <-codes:
			if code != http.StatusFound && code != http.StatusSeeOther {
				t.Fatalf("an admitted request got status %d, want a redirect", code)
			}
			redirects++
		case <-time.After(3 * time.Second):
			t.Fatal("an admitted login request never completed")
		}
	}
	if redirects != 2 {
		t.Fatalf("redirects=%d, want 2", redirects)
	}
	if len(entered) != 0 {
		t.Fatalf("%d extra verifications entered Argon2id", len(entered))
	}
}

func TestReissueRejectsExpiredSession(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC", HostPubkey: "ssh-ed25519 AAAA host", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	if _, err := rig.store.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)

	rig.clock.Advance(2 * time.Minute)
	resp := postForm(t, client, rig.srv.URL, "/console/reissue", url.Values{"session_id": {sess.ID}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("reissue on an expired session status = %d, want 409", resp.StatusCode)
	}
}

// TestReissueConfirmPageKeepsOldLinkUntilConfirmed pins the two-step reissue:
// the first POST only renders the confirmation page and must not revoke the
// current link; the old token still activates the session afterwards.
func TestReissueConfirmPageKeepsOldLinkUntilConfirmed(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC", HostPubkey: "ssh-ed25519 AAAA host", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	token, err := rig.store.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)

	resp := postForm(t, client, rig.srv.URL, "/console/reissue", url.Values{"session_id": {sess.ID}}, rig.srv.URL)
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reissue confirm page status = %d", resp.StatusCode)
	}
	if !strings.Contains(page, "重签会使旧链接立即失效") {
		t.Fatalf("confirm page missing the warning")
	}
	if _, err := rig.store.ConsumeToken(token, "agent-key"); err != nil {
		t.Fatalf("old link was revoked before confirmation: %v", err)
	}
}

// TestTemplatesHaveNoInlineScriptHandlers pins the CSP contract: pages are
// served with default-src 'none' and no script-src, so inline event handlers
// would silently not run. No template may rely on them.
func TestTemplatesHaveNoInlineScriptHandlers(t *testing.T) {
	names, err := fs.Glob(templateFS, "templates/*.tmpl")
	if err != nil {
		t.Fatalf("glob templates: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("no templates found")
	}
	forbidden := []string{"onsubmit", "onclick", "onchange", "javascript:"}
	for _, name := range names {
		raw, err := templateFS.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		lower := strings.ToLower(string(raw))
		for _, needle := range forbidden {
			if strings.Contains(lower, needle) {
				t.Fatalf("%s contains %q, which the console CSP would block", name, needle)
			}
		}
	}
	if strings.Contains(consoleCSP, "script-src") {
		t.Fatalf("console CSP was relaxed with script-src: %q", consoleCSP)
	}
}

func TestAuditLogCommandIdentityIsBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute})
	defer st.Stop()
	audit, err := OpenAuditLog(path, st)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	start := []byte(`{"phase":"start","id":1,"text":"echo one","text_sha256":"aa"}`)
	if err := audit.RecordCommandStart("s1", start); err != nil {
		t.Fatalf("first start: %v", err)
	}
	// The design binds identity to the request content: an exact retry of the
	// same request is idempotent, not a protocol violation.
	if err := audit.RecordCommandStart("s1", start); err != nil {
		t.Fatalf("identical start replay: %v, want the idempotent ack", err)
	}
	if err := audit.RecordCommandStart("s1", []byte(`{"phase":"start","id":1,"text":"echo two","text_sha256":"aa"}`)); err == nil {
		t.Fatal("same id with different text was accepted; want a conflict error")
	}
	if err := audit.RecordCommandStart("s1", []byte(`{"phase":"start","id":1,"text":"echo one","text_sha256":"bb"}`)); err == nil {
		t.Fatal("same id with a different text_sha256 was accepted; want a conflict error")
	}
	if err := audit.RecordCommandStart("s2", []byte(`{"phase":"start","id":1,"text":"echo other"}`)); err != nil {
		t.Fatalf("same id in another session must be independent: %v", err)
	}

	audit.RecordCommandResult("s1", []byte(`{"phase":"result","id":1,"exit":0}`))
	audit.RecordCommandResult("s1", []byte(`{"phase":"result","id":1,"exit":0}`))
	if err := audit.RecordCommandResult("s1", []byte(`{"phase":"result","id":1,"exit":3}`)); err == nil {
		t.Fatal("conflicting result exit was acknowledged")
	}
	// Once settled, the id is closed for business: even the identical request
	// is a replay violation again rather than an idempotent retry.
	if err := audit.RecordCommandStart("s1", start); err == nil {
		t.Fatal("a start replay after the record settled was accepted")
	}

	cmd1 := audit.Commands("s1")
	if len(cmd1) != 1 || cmd1[0].Text != "echo one" || cmd1[0].Exit != 0 {
		t.Fatalf("s1 commands invalid: count=%d", len(cmd1))
	}
	cmd2 := audit.Commands("s2")
	if len(cmd2) != 1 || cmd2[0].Text != "echo other" {
		t.Fatalf("s2 commands invalid: count=%d", len(cmd2))
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	text := string(raw)
	if n := strings.Count(text, `"kind":"command-start"`); n != 2 {
		t.Fatalf("audit has %d start records, want 2 (one per session; the idempotent replay adds none)", n)
	}
	if n := strings.Count(text, `"kind":"command-result"`); n != 1 {
		t.Fatalf("audit has %d result records, want 1", n)
	}
	if n := strings.Count(text, `"event":"command-start-conflict"`); n != 2 {
		t.Fatalf("command-start-conflict lines = %d, want 2", n)
	}
	if n := strings.Count(text, `"event":"command-start-replay"`); n != 1 {
		t.Fatalf("command-start-replay lines = %d, want 1 (the post-settle attempt)", n)
	}
}

func TestLogoutClearsSessionCookie(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	login(t, rig, client)

	page, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("console page: %v", err)
	}
	markup := body(t, page)
	if !strings.Contains(markup, `action="/console/logout"`) {
		t.Fatal("console page has no logout entry")
	}

	resp := postForm(t, client, rig.srv.URL, "/console/logout", nil, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status = %d, want 303", resp.StatusCode)
	}
	page, err = client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("console after logout: %v", err)
	}
	body(t, page)
	if page.StatusCode != http.StatusFound {
		t.Fatalf("console after logout = %d, want redirect to login", page.StatusCode)
	}
}

func TestExpiredPairingCodeIsClientError(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	login(t, rig, client)

	sess, err := rig.store.Register(relay.HostInfo{Hostname: "expired", HostPubkey: "ssh-ed25519 AAAA expired", RemoteIP: "10.0.0.9"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	rig.clock.Advance(11 * time.Minute)
	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	page := body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired code status = %d, want 400", resp.StatusCode)
	}
	// Either the code is still pending-past-expiry or the janitor already
	// reaped it; both must report the expired code, never a state conflict.
	if !strings.Contains(page, "配对码已过期") {
		t.Fatalf("expired code page lacks the expired hint (len=%d)", len(page))
	}
	if strings.Contains(page, "已批准或已关闭") {
		t.Fatal("expired code reports a state conflict")
	}
}

// TestExpiredCodeAfterReapShowsExpiredHint reproduces the field report: once a
// listing (or the janitor) has closed the expired pending session, a late
// approve still has to say the code expired instead of a state conflict.
func TestExpiredCodeAfterReapShowsExpiredHint(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	login(t, rig, client)

	sess, err := rig.store.Register(relay.HostInfo{Hostname: "expired-late", HostPubkey: "ssh-ed25519 AAAA expired", RemoteIP: "10.0.0.21"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	rig.clock.Advance(relay.DefaultCodeTTL + time.Minute)
	// Listing reaps the expired pending session on the fake clock; relying on
	// the real-time janitor would make the request race the reap.
	rig.store.Pending()
	if got, _ := rig.store.Get(sess.ID); got.State != relay.StateClosed || got.CloseReason != "code-expired" {
		t.Fatalf("reaped state=%q reason=%q, want closed/code-expired", got.State, got.CloseReason)
	}

	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	page := body(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("approve after reap status = %d, want 400", resp.StatusCode)
	}
	if !strings.Contains(page, "配对码已过期") {
		t.Fatalf("approve after reap page lacks the expired hint (len=%d)", len(page))
	}
	if strings.Contains(page, "已批准或已关闭") {
		t.Fatal("approve after reap reports a state conflict instead of an expired code")
	}
	assertNoStoreHeaders(t, "expired-code page", resp)
}

// TestApproveAlreadyApprovedIsConflict keeps the real conflict distinct from
// the expired-code hint: approving twice must still answer 409.
func TestApproveAlreadyApprovedIsConflict(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "twice", HostPubkey: "ssh-ed25519 AAAA twice", RemoteIP: "10.0.0.22"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	if _, err := rig.store.Approve(sess.ID, sess.Code); err != nil {
		t.Fatalf("first approve: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)

	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	page := body(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second approve status = %d, want 409", resp.StatusCode)
	}
	if !strings.Contains(page, "已批准或已关闭") {
		t.Fatal("second approve does not report the state conflict")
	}
	// P3-5: the conflict renders the console page (navigation present) with a
	// next step rather than a bare text response.
	if !strings.Contains(page, "/console") || !strings.Contains(page, "重新运行 host") {
		t.Fatalf("conflict page lacks navigation or next step: %s", redactedPage(page))
	}
	if strings.Contains(page, "配对码已过期") {
		t.Fatal("second approve misreports the state conflict as an expired code")
	}
}

// TestConsolePagesAreNotCacheable pins the cache and referrer headers on every
// page the console renders, the pending-code page included.
func TestConsolePagesAreNotCacheable(t *testing.T) {
	rig := newConsoleRig(t)
	if _, err := rig.store.Register(relay.HostInfo{Hostname: "PC-HDR", HostPubkey: "ssh-ed25519 AAAA hdr", RemoteIP: "10.0.0.23"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	client := rig.client(t)

	resp, err := client.Get(rig.srv.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", resp.StatusCode)
	}
	assertNoStoreHeaders(t, "login page", resp)

	login(t, rig, client)
	for _, path := range []string{"/console", "/console/audit", "/console/download"} {
		resp, err := client.Get(rig.srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
		}
		assertNoStoreHeaders(t, path, resp)
	}
}

func assertNoStoreHeaders(t *testing.T, label string, resp *http.Response) {
	t.Helper()
	if cd := resp.Header.Get("Cache-Control"); cd != "no-store" {
		t.Fatalf("%s Cache-Control = %q, want no-store", label, cd)
	}
	if rp := resp.Header.Get("Referrer-Policy"); rp != "no-referrer" {
		t.Fatalf("%s Referrer-Policy = %q, want no-referrer", label, rp)
	}
}

func TestAuditFailuresAreVisible(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: consoleExternalURL})
	defer st.Stop()
	audit, err := OpenAuditLog(path, st)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer audit.Close()
	if err := audit.file.Close(); err != nil {
		t.Fatalf("close underlying file: %v", err)
	}
	if err := audit.RecordCommandUnknown("session-x", 7); err == nil {
		t.Fatal("RecordCommandUnknown swallowed a write failure")
	}
	if !audit.AuditUnavailable() {
		t.Fatal("audit did not mark itself unavailable")
	}
	if err := audit.RecordConsoleEvent("login-failed"); err == nil {
		t.Fatal("RecordConsoleEvent swallowed a write failure")
	}
}

func TestClientIPUsesRightmostForwardedHop(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.66, 198.51.100.9")
	if got := clientip.ClientIP(req, "X-Forwarded-For"); got != "198.51.100.9" {
		t.Fatalf("clientIP = %q, want the rightmost (edge-written) hop", got)
	}
	if got := clientip.ClientIP(req, ""); got != "127.0.0.1" {
		t.Fatalf("clientIP without a trusted header = %q, want RemoteAddr", got)
	}
}

// redactedPage summarizes a page without echoing pairing codes or tokens.
func redactedPage(page string) string {
	return fmt.Sprintf("page_len=%d", len(page))
}

func TestRedactedPageHidesCredentials(t *testing.T) {
	page := "配对码 ABCD-12 · https://relay.example.test/#token=SYNTHETICTOKENVALUE"
	out := redactedPage(page)
	if strings.Contains(out, "ABCD-12") || strings.Contains(out, "SYNTHETICTOKENVALUE") {
		t.Fatalf("redacted page leaks credential-shaped values: %s", out)
	}
}

// recordingSink captures audit events so tests can assert their exact names.
type recordingSink struct {
	mu     sync.Mutex
	events []string
}

func (r *recordingSink) RecordConsoleEvent(event string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
	return nil
}

func (r *recordingSink) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

// TestLoginThrottleEventsShareOneName drives both throttling branches (source
// backoff and the in-flight verification budget) and pins the audit event
// name to "login-throttled"; the log line keeps its own wording.
func TestLoginThrottleEventsShareOneName(t *testing.T) {
	rig := newConsoleRig(t)
	sink := &recordingSink{}
	rig.mux.SetEventSink(sink)
	client := rig.client(t)

	for i := 0; i < 5; i++ {
		resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {"wrong"}}, rig.srv.URL)
		body(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong login %d status = %d, want 401", i, resp.StatusCode)
		}
	}
	resp := postForm(t, client, rig.srv.URL, "/login", url.Values{"password": {testConsolePassword}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("login during backoff status = %d, want 429", resp.StatusCode)
	}

	clock := newFakeClock()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	// Same hazard as TestLoginInflightVerificationBudget: the assertions
	// below run while the held verification is still blocked on release, and
	// a t.Fatalf there would unwind past the inline close into the rig
	// cleanup, where httptest.Server.Close waits for the blocked login
	// request and turns the failed assertion into a package-wide test
	// timeout that hides it. Release idempotently and defer it before the rig
	// is created.
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	rig2 := newConsoleRigWith(t, clock, AuthConfig{
		Now:         clock.Now,
		MaxInflight: 1,
		Verify: func(string) bool {
			entered <- struct{}{}
			<-release
			return true
		},
	})
	sink2 := &recordingSink{}
	rig2.mux.SetEventSink(sink2)
	held := make(chan int, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, rig2.srv.URL+"/login", strings.NewReader("password=x"))
		if err != nil {
			held <- -1
			return
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", rig2.srv.URL)
		resp, err := rig2.srv.Client().Do(req)
		if err != nil {
			held <- -1
			return
		}
		body(t, resp)
		held <- resp.StatusCode
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("verification never entered")
	}
	resp2 := postForm(t, rig2.client(t), rig2.srv.URL, "/login", url.Values{"password": {"x"}}, rig2.srv.URL)
	body(t, resp2)
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("login over the in-flight budget status = %d, want 429", resp2.StatusCode)
	}
	unblock()
	if code := <-held; code != http.StatusFound {
		t.Fatalf("held login status = %d, want 302", code)
	}

	for name, sink := range map[string]*recordingSink{"source throttle": sink, "inflight throttle": sink2} {
		events := sink.snapshot()
		found := false
		for _, e := range events {
			if e == "login throttled" {
				t.Fatalf("%s emitted the old spaced event name: %v", name, events)
			}
			if e == "login-throttled" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s did not emit login-throttled: %v", name, events)
		}
	}

}

func TestAuditPageRendersFileTransfers(t *testing.T) {
	rig := newConsoleRig(t)
	rig.audit.sessions = []AuditRecord{{SessionID: "s1", Hostname: "PC", State: relay.StateClosed, CreatedAt: "2026-12-15T12:00:00Z"}}
	rig.audit.files = map[string][]FileRecord{"s1": {
		{
			SessionID: "s1", ID: 1, Dir: "push", Path: "/srv/data.bin", Bytes: 4096,
			SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Status: "completed", At: "2026-12-15T12:00:01Z",
		},
		{SessionID: "s1", ID: 2, Dir: "pull", Path: "/srv/secret.txt", Status: "unknown", At: "2026-12-15T12:00:02Z"},
	}}
	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	page := body(t, resp)
	for _, want := range []string{"文件传输", "/srv/data.bin", "上传", "0123456789abcdef", "完成", "/srv/secret.txt", "下载", "结果未知"} {
		if !strings.Contains(page, want) {
			t.Fatalf("audit page missing %q (len=%d)", want, len(page))
		}
	}
	if strings.Contains(page, "0123456789abcdef0123456789abcdef") {
		t.Fatal("audit page shows the full sha256 instead of its 16-character prefix")
	}
}

// TestApproveAcceptsLowercaseCode covers P3-7: the pairing code is uppercased
// and de-spaced before the constant-time compare, so a lowercase entry works.
func TestApproveAcceptsLowercaseCode(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC-CASE", OS: "linux", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA host", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	client := rig.client(t)
	login(t, rig, client)

	lower := strings.ToLower(sess.Code)
	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {lower}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lowercase code approve status = %d, want 200", resp.StatusCode)
	}
}

// TestStatusLabelsTranslate covers P3-5: session state, close reason and command
// status render in Chinese, with the wire value kept for matching logs.
func TestStatusLabelsTranslate(t *testing.T) {
	if got := stateLabel(relay.StateClosed); got != "已关闭" {
		t.Fatalf("stateLabel(closed) = %q", got)
	}
	if got := stateLabel(relay.StateActive); got != "进行中" {
		t.Fatalf("stateLabel(active) = %q", got)
	}
	if got := CloseReasonLabel("host-lost"); got != "用户端断开（host-lost）" {
		t.Fatalf("CloseReasonLabel(host-lost) = %q", got)
	}
	if got := CloseReasonLabel("control-send-overflow"); got != "控制消息积压（control-send-overflow）" {
		t.Fatalf("CloseReasonLabel(control-send-overflow) = %q", got)
	}
	if got := CloseReasonLabel("some-new-reason"); got != "some-new-reason" {
		t.Fatalf("CloseReasonLabel(unknown) = %q", got)
	}
	if got := (CmdRecord{Status: "completed"}).StatusLabel(); got != "完成" {
		t.Fatalf("cmd StatusLabel(completed) = %q", got)
	}
	if got := (CmdRecord{Status: "unknown"}).ExitLabel(); got != "-" {
		t.Fatalf("cmd ExitLabel(unknown) = %q", got)
	}
}

// TestApproveAcceptsSpacedLowercaseCode covers P3-7's "去空格": a code pasted
// with surrounding and interior spaces still matches after normalization.
func TestApproveAcceptsSpacedLowercaseCode(t *testing.T) {
	rig := newConsoleRig(t)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC-SPACE", OS: "linux", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA space", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	client := rig.client(t)
	login(t, rig, client)

	// Lowercase and split with spaces on each side of the dash.
	spaced := "  " + strings.ToLower(strings.ReplaceAll(sess.Code, "-", " - ")) + "  "
	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {spaced}}, rig.srv.URL)
	body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("spaced code approve status = %d, want 200", resp.StatusCode)
	}
}

// TestConsoleLinkValidityFollowsTokenTTL covers P3: the one-time link box
// renders the configured token TTL instead of a hard-coded "默认 5 分钟".
func TestConsoleLinkValidityFollowsTokenTTL(t *testing.T) {
	rig := newConsoleRigTokenTTL(t, 7*time.Minute)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC-TTL", OS: "linux", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA ttl", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	client := rig.client(t)
	login(t, rig, client)

	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "有效期最长 7 分钟") {
		t.Fatalf("console page missing configured token TTL: %s", redactedPage(page))
	}
	if strings.Contains(page, "默认 5 分钟") {
		t.Fatal("console page still hard-codes the 5-minute default")
	}
}

func TestTokenTTLText(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{5 * time.Minute, "有效期最长 5 分钟"},
		{90 * time.Second, "有效期最长 90 秒"},
		{0, "有效期以服务端配置为准"},
		{-time.Second, "有效期以服务端配置为准"},
	}
	for _, tc := range cases {
		if got := tokenTTLText(tc.in); got != tc.want {
			t.Fatalf("tokenTTLText(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPlatformLabel(t *testing.T) {
	cases := []struct {
		goos, goarch, want string
	}{
		{"windows", "amd64", "Windows x64"},
		{"linux", "amd64", "Linux x86_64"},
		{"darwin", "arm64", "macOS arm64"},
		{"linux", "arm64", "Linux arm64"},
		{"darwin", "amd64", "macOS x86_64"},
		{"freebsd", "amd64", "freebsd/amd64"},
		{"linux", "riscv64", "linux/riscv64"},
	}
	for _, tc := range cases {
		if got := platformLabel(tc.goos, tc.goarch); got != tc.want {
			t.Fatalf("platformLabel(%s, %s) = %q, want %q", tc.goos, tc.goarch, got, tc.want)
		}
	}
}

// TestConsolePlatformColumnUsesReadableLabel covers the system column showing
// raw Go values (windows/amd64) instead of a readable label.
func TestConsolePlatformColumnUsesReadableLabel(t *testing.T) {
	rig := newConsoleRig(t)
	if _, err := rig.store.Register(relay.HostInfo{Hostname: "PC-PLAT", OS: "windows", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA plat", RemoteIP: "127.0.0.1"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)

	resp, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET console: %v", err)
	}
	page := body(t, resp)
	if !strings.Contains(page, "Windows x64") {
		t.Fatalf("console page missing readable platform label: %s", redactedPage(page))
	}
	if strings.Contains(page, "windows/amd64") {
		t.Fatal("console page still shows raw GOOS/GOARCH")
	}
}

// TestConsoleLinkValidityCappedBySessionTTL covers P3: a token never outlives
// its session, so with session-ttl shorter than token-ttl the page must show
// the session cap instead of the longer token TTL.
func TestConsoleLinkValidityCappedBySessionTTL(t *testing.T) {
	rig := newConsoleRigTTLs(t, 3*time.Minute, 7*time.Minute)
	sess, err := rig.store.Register(relay.HostInfo{Hostname: "PC-CAP", OS: "linux", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA cap", RemoteIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_ = rig.store.SetHostConnected(sess.ID, true)
	client := rig.client(t)
	login(t, rig, client)

	resp := postForm(t, client, rig.srv.URL, "/console/approve", url.Values{"session_id": {sess.ID}, "code": {sess.Code}}, rig.srv.URL)
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "有效期最长 3 分钟") {
		t.Fatalf("console page missing session-capped validity: %s", redactedPage(page))
	}
	if strings.Contains(page, "7 分钟") {
		t.Fatal("console page shows the longer token TTL instead of the session cap")
	}
}

// TestAuditPageRendersFailureReason covers the operator's view of a failed
// transfer: the status alone says nothing, so the reason has to be on the page,
// and a reason that holds markup must stay text.
func TestAuditPageRendersFailureReason(t *testing.T) {
	rig := newConsoleRig(t)
	rig.audit.sessions = []AuditRecord{{SessionID: "s1", Hostname: "PC", State: relay.StateClosed, CreatedAt: "2026-12-15T12:00:00Z"}}
	rig.audit.files = map[string][]FileRecord{"s1": {
		{
			SessionID: "s1", ID: 1, Dir: "pull", Path: "/srv/missing.bin", Status: "failed",
			Reason: `open /srv/missing.bin: file does not exist`, At: "2026-12-15T12:00:01Z",
		},
		{
			SessionID: "s1", ID: 2, Dir: "remove", Path: "/srv/a<b>&c.bin", Status: "failed",
			Reason: `<script>alert(1)</script> & "quoted"`, At: "2026-12-15T12:00:02Z",
		},
		{
			SessionID: "s1", ID: 3, Dir: "push", Path: "/srv/ok.bin", Status: "completed",
			BytesSet: true, At: "2026-12-15T12:00:03Z",
		},
		{
			SessionID: "s1", ID: 4, Dir: "pull", Path: "/srv/dropped.bin", Status: "unknown",
			Reason: "relay-restart", At: "2026-12-15T12:00:04Z",
		},
	}}
	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	page := body(t, resp)
	for _, want := range []string{
		"原因",
		"open /srv/missing.bin: file does not exist",
		"服务端重启结算（relay-restart）",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("audit page missing %q (len=%d)", want, len(page))
		}
	}
	// The hostile reason renders escaped: neither the tag nor a raw ampersand
	// may survive into the page.
	for _, forbidden := range []string{"<script>alert(1)</script>", `&"quoted"`} {
		if strings.Contains(page, forbidden) {
			t.Fatalf("audit page rendered the reason as markup: %q", forbidden)
		}
	}
	for _, escaped := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&amp; &#34;quoted&#34;"} {
		if !strings.Contains(page, escaped) {
			t.Fatalf("audit page missing the escaped reason %q", escaped)
		}
	}
	// A completed record without a reason keeps the dash used by the other
	// empty columns, so an old host still reads the same.
	if got := strings.Count(page, "<td>-</td>"); got < 1 {
		t.Fatalf("audit page has no dash for the reason-less record")
	}
}

// TestFileRecordReasonLabelBackwardCompatible pins the console label for a
// record written by a host that reports no reason.
func TestFileRecordReasonLabelBackwardCompatible(t *testing.T) {
	if got := (FileRecord{Status: "failed"}).ReasonLabel(); got != "-" {
		t.Fatalf("reason label without a reason = %q, want -", got)
	}
	if got := (FileRecord{Status: "failed", Reason: "权限不足"}).ReasonLabel(); got != "权限不足" {
		t.Fatalf("reason label = %q, want the recorded text", got)
	}
}

// TestConsolePlatformLabelSanitisesUntrustedFields covers the 系统 column
// rendering host-supplied os/arch: a bidi override or control character must
// not survive into the pending approval list, whether it arrived through the
// relay ingress or was written to the store by an older server.
func TestConsolePlatformLabelSanitisesUntrustedFields(t *testing.T) {
	cases := []struct {
		name       string
		goos       string
		goarch     string
		wantAbsent string
		wantShown  string
	}{
		{"known pair with bidi override", "windows‮", "amd64", "‮", "Windows x64"},
		{"unknown pair with control chars", "win\rdows​", "amd\x07", "​", "windows/amd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := platformLabel(tc.goos, tc.goarch)
			if strings.Contains(got, tc.wantAbsent) {
				t.Fatalf("platformLabel(%q, %q) = %q, still carries %q", tc.goos, tc.goarch, got, tc.wantAbsent)
			}
			if got != tc.wantShown {
				t.Fatalf("platformLabel(%q, %q) = %q, want %q", tc.goos, tc.goarch, got, tc.wantShown)
			}
		})
	}

	rig := newConsoleRig(t)
	if _, err := rig.store.Register(relay.HostInfo{
		Hostname: "PC-BIDI", OS: "windows‮", Arch: "amd64", HostPubkey: "ssh-ed25519 AAAA bidi", RemoteIP: "127.0.0.1",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET console: %v", err)
	}
	page := body(t, resp)
	if strings.Contains(page, "‮") {
		t.Fatalf("pending list renders bidi override from os field: %s", redactedPage(page))
	}
	if !strings.Contains(page, "Windows x64") {
		t.Fatalf("pending list lost the platform label: %s", redactedPage(page))
	}
}

// TestAuditPageSanitizesLegacyDirtyHostname pins the render/load fallback for
// the dirty-value window: an audit.jsonl written before the ingress cleanup
// carried a hostname with a bidi override must not put that character on the
// audit page.
func TestAuditPageSanitizesLegacyDirtyHostname(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := `{"kind":"session","session_id":"s1","hostname":"PC‮evil","state":"closed","event":"registered","ts":"2026-12-15T12:00:00Z"}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	clock := newFakeClock()
	st := relay.NewStore(relay.Config{
		SessionTTL:      time.Hour,
		TokenTTL:        time.Hour,
		ExternalURL:     consoleExternalURL,
		RegisterBurst:   100,
		JanitorInterval: time.Hour,
		Now:             clock.Now,
	})
	defer st.Stop()
	audit, err := OpenAuditLog(path, st)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()
	if records := audit.Sessions(); len(records) != 1 || strings.Contains(records[0].Hostname, "‮") {
		t.Fatalf("loaded sessions = %+v, want the dirty hostname cleaned", records)
	}
	m := NewMux(st, audit, AuthConfig{Password: testConsolePassword, Now: clock.Now})
	srv := httptest.NewTLSServer(m)
	t.Cleanup(srv.Close)
	rig := &consoleRig{srv: srv, store: st, clock: clock}
	client := rig.client(t)
	login(t, rig, client)
	resp, err := client.Get(rig.srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	page := body(t, resp)
	if strings.Contains(page, "‮") {
		t.Fatal("audit page carries U+202E from the legacy audit.jsonl")
	}
	if !strings.Contains(page, "PCevil") {
		t.Fatal("audit page does not render the cleaned hostname")
	}
}

// TestLinkForKeepsBasePathAndOverridesFragment pins the remote-link contract
// (F2): the token fragment must replace whatever fragment the configured base
// URL carries, because the agent requires the fragment to start with
// "token=". Concatenating "#token=" after a base that already has a fragment
// produced a link whose fragment was the base's, so the agent refused it.
func TestLinkForKeepsBasePathAndOverridesFragment(t *testing.T) {
	const token = "T0ken-Value_1"
	cases := []struct {
		external string
		want     string
	}{
		{"https://relay.example.test", "https://relay.example.test/#token=" + token},
		{"https://relay.example.test/#section", "https://relay.example.test/#token=" + token},
		{"https://relay.example.test/relay#x", "https://relay.example.test/relay/#token=" + token},
		{"https://relay.example.test/relay/", "https://relay.example.test/relay/#token=" + token},
		{"https://relay.example.test:8443/base?x=1", "https://relay.example.test:8443/base/?x=1#token=" + token},
		{"https://[::1]:8443/path", "https://[::1]:8443/path/#token=" + token},
		{"https://relay.example.test/#a%20b", "https://relay.example.test/#token=" + token},
		{"http://192.0.2.10:8080", "http://192.0.2.10:8080/#token=" + token},
	}
	for _, tc := range cases {
		got := LinkFor(tc.external, token)
		if got != tc.want {
			t.Errorf("LinkFor(%q) = %q, want %q", tc.external, got, tc.want)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("link for %q does not parse: %v", tc.external, err)
		}
		if u.Fragment != "token="+token {
			t.Errorf("LinkFor(%q) fragment = %q, want %q", tc.external, u.Fragment, "token="+token)
		}
		if strings.Contains(got, "section") || strings.Contains(got, "%20") {
			t.Errorf("LinkFor(%q) = %q still carries the base fragment", tc.external, got)
		}
	}
}
