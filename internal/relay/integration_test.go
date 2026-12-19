package relay_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/relay"
)

const (
	integrationPassword = "test-only-synthetic-credential"
	integrationExternal = "https://relay.example.test"
)

type chainOptions struct {
	failAudit bool
}

type fullChain struct {
	store     *relay.Store
	srv       *httptest.Server
	audit     *console.AuditLog
	auditPath string
	logs      *bytes.Buffer
	host      *host.Conn
	serveErr  chan error
	client    *http.Client
}

func startFullChain(t *testing.T, opts chainOptions) *fullChain {
	t.Helper()
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	audit, err := console.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	if opts.failAudit {
		if err := audit.Close(); err != nil {
			t.Fatalf("Close audit for failure injection: %v", err)
		}
	}
	st := relay.NewStore(relay.Config{
		SessionTTL:     time.Minute,
		TokenTTL:       time.Minute,
		CodeTTL:        time.Minute,
		ExternalURL:    integrationExternal,
		RegisterBurst:  1000,
		MaxPending:     100,
		OnSessionEvent: audit.OnSessionEvent,
	})
	audit.SetStore(st)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		st.Stop()
		if !opts.failAudit {
			audit.Close()
		}
	})

	consoleMux := console.NewMux(st, audit, console.AuthConfig{Password: integrationPassword})
	var logs bytes.Buffer
	consoleMux.SetLogger(log.New(&logs, "", 0))
	consoleMux.SetEventSink(audit)
	root := http.NewServeMux()
	root.Handle("/ws/", relay.NewHandler(st, audit))
	root.Handle("/", consoleMux)
	srv := httptest.NewServer(root)
	t.Cleanup(srv.Close)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- host.Serve(ctx, hostConn, host.Options{
			SessionTTL:   time.Minute,
			AuditTimeout: 2 * time.Second,
			SFTP:         host.SFTPSubsystem,
		})
	}()

	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	jar, _ := cookiejar.New(nil)
	client.Jar = jar

	return &fullChain{
		store:     st,
		srv:       srv,
		audit:     audit,
		auditPath: auditPath,
		logs:      &logs,
		host:      hostConn,
		serveErr:  serveErr,
		client:    client,
	}
}

func (c *fullChain) login(t *testing.T) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, c.srv.URL+"/login", strings.NewReader(url.Values{"password": {integrationPassword}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.srv.URL)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
}

// approve enters the pairing code in the console and returns the display
// link, proving the code-gated path is the one operators use.
func (c *fullChain) approve(t *testing.T) string {
	t.Helper()
	session, ok := c.store.Get(c.host.SessionID())
	if !ok {
		t.Fatal("host session missing from the store")
	}
	c.login(t)
	form := url.Values{"session_id": {session.ID}, "code": {session.Code}}
	req, _ := http.NewRequest(http.MethodPost, c.srv.URL+"/console/approve", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.srv.URL)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d (%s)", resp.StatusCode, redactedBody(raw))
	}
	re := regexp.MustCompile(regexp.QuoteMeta(integrationExternal) + `/#token=([A-Za-z0-9_-]+)`)
	m := re.FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("approve page has no display link (%s)", redactedBody(raw))
	}
	if !strings.Contains(session.Code, "-") {
		t.Fatalf("pairing code has an unexpected shape")
	}
	return c.srv.URL + "/#token=" + m[1]
}

func (c *fullChain) connectAgent(t *testing.T, link string) *agent.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := agent.Connect(ctx, link)
	if err != nil {
		t.Fatalf("agent.Connect: %v", err)
	}
	t.Cleanup(sess.Close)
	return sess
}

func (c *fullChain) auditText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(c.auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	return string(raw)
}

func TestEndToEndCommandIsAudited(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	var out bytes.Buffer
	exit, err := sess.Exec("echo chain-audited", false, &out)
	if err != nil || exit != 0 {
		t.Fatalf("Exec = %d, %v (out %q)", exit, err, out.String())
	}
	if !strings.Contains(out.String(), `"stdout_tail":"chain-audited`) {
		t.Fatalf("exec output lacks chain-audited (len=%d)", out.Len())
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw := rig.auditText(t)
		if strings.Contains(raw, `"kind":"command-start"`) && strings.Contains(raw, `"kind":"command-result"`) {
			if !strings.Contains(raw, `"text":"echo chain-audited"`) {
				t.Fatalf("audit start record lacks the command text")
			}
			if !strings.Contains(raw, `"status":"completed"`) {
				t.Fatalf("audit result record lacks completed status")
			}
			// The audit trail must never carry pairing codes or tokens.
			session, _ := rig.store.Get(rig.host.SessionID())
			for i, secret := range []string{session.Code, strings.TrimPrefix(link, rig.srv.URL+"/#token=")} {
				if secret != "" && strings.Contains(raw, secret) {
					t.Fatalf("audit log leaks a credential (field=%d)", i)
				}
			}
			if logs := rig.logs.String(); strings.Contains(logs, strings.TrimPrefix(link, rig.srv.URL+"/#token=")) {
				t.Fatalf("console log leaks the token")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit log lacks a reconciled start/result pair")
}

func TestEndToEndAuditFailureBlocksExecution(t *testing.T) {
	rig := startFullChain(t, chainOptions{failAudit: true})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	marker := filepath.Join(t.TempDir(), "must-not-exist")
	var out bytes.Buffer
	_, err := sess.Exec("touch "+marker, false, &out)
	if err == nil {
		t.Fatalf("exec succeeded although audit persistence failed (out %q)", out.String())
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("command ran without a durable audit record: stat err = %v", statErr)
	}
}

func TestEndToEndDisconnectLeavesUnknownResult(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	done := make(chan struct{})
	var out bytes.Buffer
	go func() {
		defer close(done)
		_, _ = sess.Exec("sleep 5", false, &out)
	}()

	// Wait until the start record is durable, then cut the agent connection.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rig.auditText(t), `"text":"sleep 5"`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(rig.auditText(t), `"text":"sleep 5"`) {
		t.Fatalf("start record for the interrupted command never appeared (audit_len=%d)", len(rig.auditText(t)))
	}
	sess.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("interrupted exec did not return")
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rig.auditText(t), `"status":"unknown"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit log has no unknown-result record after disconnect (audit_len=%d)", len(rig.auditText(t)))
}

// redactedBody summarizes a response body without echoing pages that may
// contain a pairing code or a one-time token.
func redactedBody(raw []byte) string {
	return fmt.Sprintf("body_len=%d", len(raw))
}

func TestRedactedBodyHidesCredentials(t *testing.T) {
	page := []byte("配对码 ABCD-12 · https://relay.example.test/#token=SYNTHETICTOKENVALUE")
	out := redactedBody(page)
	if strings.Contains(out, "ABCD-12") || strings.Contains(out, "SYNTHETICTOKENVALUE") {
		t.Fatalf("redacted body leaks credential-shaped values: %s", out)
	}
}

// auditFileLine is the subset of an audit JSONL record this package asserts.
type auditFileLine struct {
	Kind      string `json:"kind"`
	SessionID string `json:"session_id"`
	ID        uint64 `json:"id"`
	Dir       string `json:"dir"`
	Path      string `json:"path"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
}

func (c *fullChain) fileAuditLines(t *testing.T) []auditFileLine {
	t.Helper()
	var out []auditFileLine
	for _, line := range strings.Split(c.auditText(t), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec auditFileLine
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec.Kind == "file-start" || rec.Kind == "file-result" {
			out = append(out, rec)
		}
	}
	return out
}

func TestEndToEndFileTransferIsAudited(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	dir := t.TempDir()
	local := filepath.Join(dir, "upload.txt")
	content := []byte("chain file audit\n第二行\n")
	if err := os.WriteFile(local, content, 0o644); err != nil {
		t.Fatalf("write local: %v", err)
	}
	remote := filepath.Join(dir, "remote", "uploaded.txt")
	if runtime.GOOS == "windows" {
		// The SFTP request server cleans a native drive path into the
		// "/C:/..." SFTP form and audits that form. Address the transfer the
		// way SFTP clients do, as the host-package Windows test does, so the
		// audited path is the path that was sent.
		remote = "/" + filepath.ToSlash(remote)
	}
	if err := sess.Push(local, remote, false); err != nil {
		t.Fatalf("Push: %v", err)
	}
	pulled := filepath.Join(dir, "downloaded.txt")
	if err := sess.Pull(remote, pulled, false); err != nil {
		t.Fatalf("Pull: %v", err)
	}

	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		lines := rig.fileAuditLines(t)
		starts, results := 0, 0
		seenDir := map[string]bool{}
		for _, rec := range lines {
			switch rec.Kind {
			case "file-start":
				starts++
				seenDir[rec.Dir] = true
				if rec.Path != remote {
					t.Fatalf("file-start path = %q, want %q", rec.Path, remote)
				}
			case "file-result":
				results++
				if rec.Path != remote || rec.Bytes != int64(len(content)) || rec.SHA256 != wantSHA || rec.Status != "completed" {
					t.Fatalf("file-result = %+v", rec)
				}
			}
		}
		if starts == 2 && results == 2 && seenDir["push"] && seenDir["pull"] {
			session, _ := rig.store.Get(rig.host.SessionID())
			for i, secret := range []string{session.Code, strings.TrimPrefix(link, rig.srv.URL+"/#token=")} {
				if secret != "" && strings.Contains(rig.auditText(t), secret) {
					t.Fatalf("audit log leaks a credential (field=%d)", i)
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit log lacks reconciled file-start/file-result pairs: %+v", rig.fileAuditLines(t))
}

func TestEndToEndQuitRecordsAgentQuit(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	var out bytes.Buffer
	if err := sess.Run(strings.NewReader("quit\n"), &out); err != nil {
		t.Fatalf("Run quit: %v", err)
	}

	sessionID := rig.host.SessionID()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := rig.store.Get(sessionID)
		if ok && got.State == relay.StateClosed {
			if got.CloseReason != "agent-quit" {
				t.Fatalf("close reason = %q, want agent-quit", got.CloseReason)
			}
			// Store.Close publishes StateClosed before it runs the synchronous
			// OnSessionEvent write, so a single read of the audit file can
			// race the durable record; wait for the record to land.
			waitAuditSessionClose(t, rig, sessionID, "agent-quit")
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("session was not closed with agent-quit after the REPL quit")
}

// waitAuditSessionClose waits until the audit JSONL carries the session close
// record for sessionID with the expected reason, then checks its fields. The
// record is written after the store marks the session closed, so polling is
// the condition; the timeout only bounds a hang.
func waitAuditSessionClose(t *testing.T, rig *fullChain, sessionID, reason string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, line := range strings.Split(rig.auditText(t), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var rec struct {
				Kind      string `json:"kind"`
				SessionID string `json:"session_id"`
				State     string `json:"state"`
				Event     string `json:"event"`
				Reason    string `json:"reason"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				continue
			}
			if rec.Kind != "session" || rec.SessionID != sessionID || rec.Event != "closed" {
				continue
			}
			if rec.State != string(relay.StateClosed) || rec.Reason != reason {
				t.Fatalf("session close record = %+v, want state closed reason %s", rec, reason)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit log lacks the %s close record", reason)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestEndToEndEOFRecordsAgentQuit covers a REPL that ends by closing its
// input (EOF) rather than typing quit: the bye frame must still name the
// close reason, unlike a dropped connection which records agent-lost.
func TestEndToEndEOFRecordsAgentQuit(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	var out bytes.Buffer
	if err := sess.Run(strings.NewReader(""), &out); err != nil {
		t.Fatalf("Run EOF: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := rig.store.Get(rig.host.SessionID())
		if ok && got.State == relay.StateClosed {
			if got.CloseReason != "agent-quit" {
				t.Fatalf("close reason = %q, want agent-quit", got.CloseReason)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("session was not closed with agent-quit after the REPL EOF")
}

// collectShellStdout decodes the agent's JSON-line stream and concatenates
// every stdout_tail field, so assertions see the command output itself rather
// than the host's response framing.
func collectShellStdout(t *testing.T, raw []byte) string {
	t.Helper()
	var out strings.Builder
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var resp struct {
			Stdout string `json:"stdout_tail"`
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("decode shell response %q: %v", line, err)
		}
		out.WriteString(resp.Stdout)
	}
	return out.String()
}

func waitCommandCompleted(t *testing.T, rig *fullChain) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rig.auditText(t), `"status":"completed"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit log has no completed command result (len=%d)", len(rig.auditText(t)))
}

// TestEndToEndLargeCommandOutputCompletes is the 81.4 regression: a command
// printing thousands of short lines used to overflow the relay's stream queue
// and tear the session down after a few dozen lines. All 5000 lines must
// arrive, the session must stay open, and the audit result must be completed.
func TestEndToEndLargeCommandOutputCompletes(t *testing.T) {
	if _, err := os.Stat("/usr/bin/seq"); err != nil {
		if _, lookErr := os.Stat("/bin/seq"); lookErr != nil {
			t.Skip("seq is not installed")
		}
	}
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	var out bytes.Buffer
	exit, err := sess.Exec("seq 1 5000", false, &out)
	if err != nil || exit != 0 {
		t.Fatalf("Exec seq 1 5000 = %d, %v", exit, err)
	}
	stdout := collectShellStdout(t, out.Bytes())
	if got := strings.Count(strings.TrimRight(stdout, "\n"), "\n") + 1; got != 5000 {
		t.Fatalf("seq 1 5000 produced %d lines, want 5000 (last=%q)", got, stdout[len(stdout)-min(len(stdout), 20):])
	}
	if !strings.HasSuffix(strings.TrimRight(stdout, "\n"), "5000") {
		t.Fatalf("seq output does not end at 5000")
	}
	// One short line per SSH write without host-side batching is what filled
	// the relay's stream queue in the field; the response count is the
	// end-to-end signal that the output crossed the channel in batches.
	if responses := bytes.Count(out.Bytes(), []byte("\n")); responses > 500 {
		t.Fatalf("seq 1 5000 arrived in %d response lines; host output is not batched", responses)
	}
	if session, ok := rig.store.Get(rig.host.SessionID()); !ok || session.State == relay.StateClosed {
		t.Fatalf("session closed during large output (state=%q reason=%q)", session.State, session.CloseReason)
	}
	waitCommandCompleted(t, rig)
}

// TestEndToEndTwoMegabyteLine covers a single output line at the protocol's
// maximum frame size; the frame is split and reassembled without tripping the
// stream budget.
func TestEndToEndTwoMegabyteLine(t *testing.T) {
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	const size = 2 << 20
	command := "head -c " + fmt.Sprint(size) + " /dev/zero | tr '\\0' x; echo"
	if runtime.GOOS == "windows" {
		// The host shell is Windows PowerShell: build the same single 2 MiB
		// line with native string repetition instead of POSIX head/tr.
		command = "('x' * " + fmt.Sprint(size) + ")"
	}
	var out bytes.Buffer
	exit, err := sess.Exec(command, false, &out)
	if err != nil || exit != 0 {
		t.Fatalf("Exec 2 MiB line = %d, %v", exit, err)
	}
	stdout := collectShellStdout(t, out.Bytes())
	if got := strings.Count(stdout, "x"); got != size {
		t.Fatalf("2 MiB line produced %d bytes, want %d", got, size)
	}
	if session, ok := rig.store.Get(rig.host.SessionID()); !ok || session.State == relay.StateClosed {
		t.Fatalf("session closed during the 2 MiB line (state=%q reason=%q)", session.State, session.CloseReason)
	}
	waitCommandCompleted(t, rig)
}

// TestEndToEndInterruptedCommandsKeepSessionUsable interrupts 64 running
// commands (agent Ctrl-C closes the shell channel) and then runs a 65th
// command on the same session. Each interrupt used to leave a pending audit
// start on the relay with no result, so the 64-entry per-session cap refused
// the 65th start and hard-paused the session. The host now reports an unknown
// result with a reason for each interrupted command while the session lives;
// the JSONL must carry those records and the session must stay usable.
func TestEndToEndInterruptedCommandsKeepSessionUsable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell marker file to know the command started before interrupting")
	}
	rig := startFullChain(t, chainOptions{})
	link := rig.approve(t)
	sess := rig.connectAgent(t, link)

	markerDir := t.TempDir()
	const interrupts = 64
	for i := 0; i < interrupts; i++ {
		marker := filepath.Join(markerDir, fmt.Sprintf("started-%d", i))
		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			_, err := sess.Exec("sh -c 'echo started > "+marker+"; exec sleep 30'", false, &out)
			done <- err
		}()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("cycle %d: command did not start", i+1)
			}
			time.Sleep(5 * time.Millisecond)
		}
		sess.Interrupt()
		select {
		case err := <-done:
			if !errors.Is(err, agent.ErrInterrupted) {
				t.Fatalf("cycle %d: interrupted Exec error = %v, want ErrInterrupted", i+1, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("cycle %d: interrupted Exec did not return", i+1)
		}
	}

	var out bytes.Buffer
	exit, err := sess.Exec("echo after-interrupts", false, &out)
	if err != nil || exit != 0 {
		t.Fatalf("command after %d interrupts = exit %d, %v", interrupts, exit, err)
	}
	if !strings.Contains(out.String(), "after-interrupts") {
		t.Fatalf("command after interrupts lost its output (len=%d)", out.Len())
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		raw := rig.auditText(t)
		if n := strings.Count(raw, `"kind":"command-result"`); n >= interrupts+1 {
			if got := strings.Count(raw, `"status":"unknown"`); got != interrupts {
				t.Fatalf("unknown command results = %d, want %d", got, interrupts)
			}
			if got := strings.Count(raw, `"reason":"命令被中断"`); got != interrupts {
				t.Fatalf("interrupted reasons = %d, want %d", got, interrupts)
			}
			if !strings.Contains(raw, `"status":"completed"`) {
				t.Fatal("final command has no completed result")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit log has %d command-result records, want %d", strings.Count(raw, `"kind":"command-result"`), interrupts+1)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
