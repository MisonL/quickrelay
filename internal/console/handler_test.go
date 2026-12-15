package console

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/relay"
)

type emptyAudit struct{}

func (emptyAudit) Sessions() []AuditRecord               { return nil }
func (emptyAudit) Commands(sessionID string) []CmdRecord { return nil }

func newConsoleTestServer(t *testing.T) (*httptest.Server, *relay.Store, *bytes.Buffer) {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	})
	m := NewMux(st, emptyAudit{}, AuthConfig{Password: "s3cret-pass"})
	var logs bytes.Buffer
	m.SetLogger(log.New(&logs, "", 0))
	srv := httptest.NewServer(m)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return srv, st, &logs
}

func noRedirectClient(srv *httptest.Server) *http.Client {
	client := srv.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	return client
}

func postForm(t *testing.T, client *http.Client, url string, values url.Values) *http.Response {
	t.Helper()
	resp, err := client.PostForm(url, values)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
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

func TestUnauthenticatedConsoleRedirectsToLogin(t *testing.T) {
	srv, _, _ := newConsoleTestServer(t)
	client := noRedirectClient(srv)
	resp, err := client.Get(srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("Location = %q, want /login", loc)
	}
}

func TestUnauthenticatedApproveRejected(t *testing.T) {
	srv, st, _ := newConsoleTestServer(t)
	sess := st.Register(relay.HostInfo{Hostname: "PC-X"})
	client := noRedirectClient(srv)
	resp := postForm(t, client, srv.URL+"/console/approve", url.Values{"session_id": {sess.ID}})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated approve status = %d, want 401", resp.StatusCode)
	}
	got, _ := st.Get(sess.ID)
	if got.State != relay.StatePending {
		t.Fatalf("session state = %q after rejected approve, want pending", got.State)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	srv, _, _ := newConsoleTestServer(t)
	client := noRedirectClient(srv)
	resp := postForm(t, client, srv.URL+"/login", url.Values{"password": {"wrong"}})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatal("wrong password issued a session cookie")
	}
}

func TestLoginAndApproveFlow(t *testing.T) {
	srv, st, logs := newConsoleTestServer(t)
	sess := st.Register(relay.HostInfo{Hostname: "PC-CONSOLE", OS: "windows", Arch: "amd64"})
	client := noRedirectClient(srv)

	resp := postForm(t, client, srv.URL+"/login", url.Values{"password": {"s3cret-pass"}})
	body(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", resp.StatusCode)
	}

	resp, err := client.Get(srv.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("console status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "PC-CONSOLE") || !strings.Contains(page, sess.Code) {
		t.Fatalf("console page missing pending session row:\n%s", page)
	}

	resp = postForm(t, client, srv.URL+"/console/approve", url.Values{"session_id": {sess.ID}})
	approvePage := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d, want 200", resp.StatusCode)
	}
	re := regexp.MustCompile(`https://relay\.example\.test/r/([A-Za-z0-9_-]+)`)
	m := re.FindStringSubmatch(approvePage)
	if m == nil {
		t.Fatalf("approve page has no remote link:\n%s", approvePage)
	}
	token := m[1]
	if strings.Contains(logs.String(), token) {
		t.Fatalf("log output leaks the remote token:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "approved") {
		t.Fatalf("approve action was not logged:\n%s", logs.String())
	}

	got, _ := st.Get(sess.ID)
	if got.State != relay.StateApproved {
		t.Fatalf("session state = %q, want approved", got.State)
	}
}

func TestForgedCookieRejected(t *testing.T) {
	srv, _, _ := newConsoleTestServer(t)
	client := noRedirectClient(srv)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/console", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "forged-value.deadbeef"})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("forged cookie status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("forged cookie Location = %q, want /login", loc)
	}
}

func TestApproveUnknownSession(t *testing.T) {
	srv, _, _ := newConsoleTestServer(t)
	client := noRedirectClient(srv)
	resp := postForm(t, client, srv.URL+"/login", url.Values{"password": {"s3cret-pass"}})
	body(t, resp)
	resp = postForm(t, client, srv.URL+"/console/approve", url.Values{"session_id": {"does-not-exist"}})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown session approve status = %d, want 404", resp.StatusCode)
	}
}

func TestAuditPageRequiresLoginAndRenders(t *testing.T) {
	srv, _, _ := newConsoleTestServer(t)
	client := noRedirectClient(srv)
	resp, err := client.Get(srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("unauthenticated audit status = %d, want 302", resp.StatusCode)
	}

	resp = postForm(t, client, srv.URL+"/login", url.Values{"password": {"s3cret-pass"}})
	body(t, resp)
	resp, err = client.Get(srv.URL + "/console/audit")
	if err != nil {
		t.Fatalf("GET audit after login: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "审计") {
		t.Fatalf("audit page lacks heading:\n%s", page)
	}
}
