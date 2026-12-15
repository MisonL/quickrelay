package relay_test

import (
	"bytes"
	"context"
	"io"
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
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/relay"
)

func TestFullServerChain(t *testing.T) {
	dataDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	base := "http://" + ln.Addr().String()
	auditPath := filepath.Join(dataDir, "audit.jsonl")

	audit, err := console.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	st := relay.NewStore(relay.Config{
		SessionTTL:     time.Minute,
		TokenTTL:       time.Minute,
		ExternalURL:    base,
		OnSessionEvent: audit.OnSessionEvent,
	})
	audit.SetStore(st)
	wsHandler := relay.NewHandler(st, relay.HandlerConfig{
		ReconnectWindow: 500 * time.Millisecond,
		Audit:           audit,
	})
	webConsole := console.NewMux(st, audit, console.AuthConfig{Password: "integration-pass"})
	webConsole.SetEventSink(audit)
	webConsole.SetLogger(log.New(io.Discard, "", 0))

	root := http.NewServeMux()
	root.Handle("/ws/", wsHandler)
	root.Handle("/", webConsole)
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: root}}
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		wsHandler.Close()
		st.Stop()
		audit.Close()
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{
			Audit: host.NewReporter(hostConn),
			SFTP:  host.SFTPSubsystem,
		})
	}()

	// Console: log in, see the pending session and approve it.
	jar, _ := cookiejar.New(nil)
	client := srv.Client()
	client.Jar = jar
	resp, err := client.PostForm(srv.URL+"/login", url.Values{"password": {"integration-pass"}})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want 200 after redirect", resp.StatusCode)
	}

	resp, err = client.Get(srv.URL + "/console")
	if err != nil {
		t.Fatalf("console: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), hostConn.Code()) {
		t.Fatalf("console page lacks pairing code %q:\n%s", hostConn.Code(), page)
	}

	resp, err = client.PostForm(srv.URL+"/console/approve", url.Values{"session_id": {hostConn.SessionID()}})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	approvePage, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d", resp.StatusCode)
	}
	linkRe := regexp.MustCompile(regexp.QuoteMeta(base) + `/r/[A-Za-z0-9_-]+`)
	link := linkRe.FindString(string(approvePage))
	if link == "" {
		t.Fatalf("approve page carries no remote link:\n%s", approvePage)
	}
	token := link[strings.LastIndex(link, "/")+1:]

	// Agent: connect through the remote link and execute a command.
	agentCtx, agentCancel := context.WithTimeout(ctx, 15*time.Second)
	defer agentCancel()
	sess, err := agent.Connect(agentCtx, link)
	if err != nil {
		t.Fatalf("agent.Connect: %v", err)
	}
	var out bytes.Buffer
	if err := sess.Run(strings.NewReader("exec echo integration-audit-command\nquit\n"), &out); err != nil {
		t.Fatalf("agent Run: %v", err)
	}
	sess.Close()
	if !strings.Contains(out.String(), "integration-audit-command") {
		t.Fatalf("agent output = %q", out.String())
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		text := string(raw)
		if strings.Contains(text, "integration-audit-command") && strings.Contains(text, `"kind":"console"`) {
			if strings.Contains(text, token) {
				t.Fatalf("audit log contains the remote token in plaintext")
			}
			if !strings.Contains(text, `"exit":0`) {
				t.Fatalf("audit log lacks the exit code record:\n%s", text)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit log missing records:\n%s", text)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
