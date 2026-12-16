package console

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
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

	rig := newConsoleRig(t)
	if err := rig.mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}
	client = rig.client(t)
	login(t, rig, client)
	return rig.srv.URL, client, dir
}

func TestDownloadPageLabelsChecksumAndHumanSize(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte("checksum-file"), 0o644); err != nil {
		t.Fatalf("write checksum: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host_windows_amd64.exe"), make([]byte, 1536), 0o644); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	rig := newConsoleRig(t)
	if err := rig.mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)

	resp, err := client.Get(rig.srv.URL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	page := body(t, resp)
	for _, want := range []string{"校验文件", "1.5 KiB", "/dl/&lt;文件名&gt;", "下载页清单只在启动时扫描，替换二进制后要重启服务"} {
		if !strings.Contains(page, want) {
			t.Fatalf("download page missing %q", want)
		}
	}
}

func TestDownloadHidesDotfiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET=must-not-leak"), 0o600); err != nil {
		t.Fatalf("write hidden file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent_linux_amd64"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	rig := newConsoleRig(t)
	if err := rig.mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}
	client := rig.client(t)
	login(t, rig, client)

	resp, err := client.Get(rig.srv.URL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	page := body(t, resp)
	if strings.Contains(page, ".env") || strings.Contains(page, "must-not-leak") {
		t.Fatal("download page lists a dotfile")
	}
	resp, err = client.Get(rig.srv.URL + "/dl/.env")
	if err != nil {
		t.Fatalf("GET hidden file: %v", err)
	}
	body(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("hidden file status = %d, want 404", resp.StatusCode)
	}
}

func TestDownloadScanLogsUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent_linux_amd64")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("chmod fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	rig := newConsoleRig(t)
	if err := rig.mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}
	if !strings.Contains(rig.logs.String(), `skip download "agent_linux_amd64"`) {
		t.Fatalf("scan did not log the skipped file (logs_len=%d)", rig.logs.Len())
	}
}

func TestHumanBytes(t *testing.T) {
	for _, tc := range []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{1048575, "1.0 MiB"},
		{1048576, "1.0 MiB"},
		{5 << 20, "5.0 MiB"},
	} {
		if got := humanBytes(tc.in); got != tc.want {
			t.Errorf("humanBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDownloadPageListsFilesWithChecksums(t *testing.T) {
	srvURL, client, _ := setupDownloads(t)
	resp, err := client.Get(srvURL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download page status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "host_windows_amd64.exe") || !strings.Contains(page, "agent_linux_amd64") {
		t.Fatalf("download page missing files (page_len=%d)", len(page))
	}
	if !strings.Contains(page, `href="/console/download"`) {
		t.Fatalf("enabled download page missing nav link (page_len=%d)", len(page))
	}
	for name, content := range map[string]string{
		"host_windows_amd64.exe": "windows-binary-content",
		"agent_linux_amd64":      "linux-agent-content",
	} {
		sum := sha256.Sum256([]byte(content))
		want := hex.EncodeToString(sum[:])
		if !strings.Contains(page, want) {
			t.Fatalf("download page missing sha256 for %s (page_len=%d)", name, len(page))
		}
	}
	if !strings.Contains(page, "Windows") || !strings.Contains(page, "Linux") {
		t.Fatalf("download page missing platform grouping (page_len=%d)", len(page))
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
		t.Fatalf("file body mismatch (len=%d)", len(raw))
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

func TestDownloadDisabledHidesNavAndExplains(t *testing.T) {
	rig := newConsoleRig(t)
	client := rig.client(t)
	login(t, rig, client)
	for _, path := range []string{"/console", "/console/audit"} {
		resp, err := client.Get(rig.srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
		page := body(t, resp)
		if strings.Contains(page, `href="/console/download"`) {
			t.Fatalf("%s renders the download nav link with downloads disabled (page_len=%d)", path, len(page))
		}
	}
	resp, err := client.Get(rig.srv.URL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disabled download page status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(page, "未配置客户端下载目录") {
		t.Fatalf("disabled download page has no explanation (page_len=%d)", len(page))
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
			t.Fatalf("GET %s status = %d, want 404 (body_len=%d)", path, resp.StatusCode, len(bodyText))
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
	rig := newConsoleRig(t)
	if err := rig.mux.EnableDownloads(dir); err != nil {
		t.Fatalf("EnableDownloads: %v", err)
	}
	client := rig.client(t)
	resp, err := client.Get(rig.srv.URL + "/console/download")
	if err != nil {
		t.Fatalf("GET download page: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("unauthenticated download page status = %d, want 302", resp.StatusCode)
	}
}
