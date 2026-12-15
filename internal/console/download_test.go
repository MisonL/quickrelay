package console

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupDownloads(t *testing.T) (srvURL string, client *http.Client, dir string) {
	t.Helper()
	dir = t.TempDir()
	files := map[string]string{
		"host_windows_amd64.exe": "windows-binary-content",
		"agent_linux_amd64":      "linux-agent-content",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", name, err)
		}
	}

	ts, st, _ := newConsoleTestServer(t)
	_ = st
	mux := ts.Config.Handler.(*Mux)
	if err := mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}

	client = ts.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	resp := postForm(t, client, ts.URL+"/login", url.Values{"password": {"s3cret-pass"}})
	body(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	return ts.URL, client, dir
}

func TestDownloadPageListsFilesWithChecksums(t *testing.T) {
	srvURL, client, dir := setupDownloads(t)
	resp, err := client.Get(srvURL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download page status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "host_windows_amd64.exe") || !strings.Contains(page, "agent_linux_amd64") {
		t.Fatalf("download page missing files:\n%s", page)
	}
	for name, content := range map[string]string{
		"host_windows_amd64.exe": "windows-binary-content",
		"agent_linux_amd64":      "linux-agent-content",
	} {
		sum := sha256.Sum256([]byte(content))
		want := hex.EncodeToString(sum[:])
		if !strings.Contains(page, want) {
			raw, _ := os.ReadFile(filepath.Join(dir, name))
			t.Fatalf("download page missing sha256 %s for %s (fixture %q):\n%s", want, name, raw, page)
		}
	}
	if !strings.Contains(page, "Windows") || !strings.Contains(page, "Linux") {
		t.Fatalf("download page missing platform grouping:\n%s", page)
	}
}

func TestDownloadFileServesContent(t *testing.T) {
	srvURL, client, _ := setupDownloads(t)
	resp, err := client.Get(srvURL + "/dl/host_windows_amd64.exe")
	if err != nil {
		t.Fatalf("GET file: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("file status = %d, want 200", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if string(raw) != "windows-binary-content" {
		t.Fatalf("file body = %q", raw)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment", cd)
	}
}

func TestDownloadHeadRequest(t *testing.T) {
	srvURL, client, dir := setupDownloads(t)
	resp, err := client.Head(srvURL + "/dl/agent_linux_amd64")
	if err != nil {
		t.Fatalf("HEAD file: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", resp.StatusCode)
	}
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) != 0 {
		t.Fatalf("HEAD returned %d body bytes", len(raw))
	}
	info, err := os.Stat(filepath.Join(dir, "agent_linux_amd64"))
	if err != nil {
		t.Fatalf("stat fixture: %v", err)
	}
	if resp.ContentLength != info.Size() {
		t.Fatalf("HEAD Content-Length = %d, want %d", resp.ContentLength, info.Size())
	}
}

func TestDownloadPathTraversalAndUnknownFile(t *testing.T) {
	srvURL, client, dir := setupDownloads(t)
	secret := filepath.Join(dir, "..", "secret.txt")
	if err := os.WriteFile(secret, []byte("must-not-leak"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	defer os.Remove(secret)

	for _, path := range []string{
		"/dl/../secret.txt",
		"/dl/%2e%2e/secret.txt",
		"/dl/" + url.PathEscape("../secret.txt"),
		"/dl/does-not-exist",
	} {
		resp, err := client.Get(srvURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		bodyText := body(t, resp)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404 (body %q)", path, resp.StatusCode, bodyText)
		}
		if strings.Contains(bodyText, "must-not-leak") {
			t.Fatalf("GET %s leaked the traversal target", path)
		}
	}
}

func TestDownloadRequiresLogin(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent_linux_amd64"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	ts, _, _ := newConsoleTestServer(t)
	mux := ts.Config.Handler.(*Mux)
	if err := mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}
	client := noRedirectClient(ts)
	resp, err := client.Get(ts.URL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("unauthenticated download page status = %d, want 302", resp.StatusCode)
	}
}
