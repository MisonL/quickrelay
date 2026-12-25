package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/console"
	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/relay"
)

// gatedStartSink wraps the real audit sink and parks file/command start
// persistence until the test releases it. While parked, the relay cannot ack
// the start, so the host's begin times out; after the release the ack is by
// definition late - the exact state item 225/1 covers: the record is durable
// on the relay, the host already refused the operation, and only a host-side
// unknown result can settle the in-flight record before the close sweep.
type gatedStartSink struct {
	inner   relay.AuditSink
	release chan struct{}
}

func (s *gatedStartSink) wait() { <-s.release }

func (s *gatedStartSink) RecordCommandStart(sessionID string, payload json.RawMessage) error {
	s.wait()
	return s.inner.RecordCommandStart(sessionID, payload)
}

func (s *gatedStartSink) RecordCommandResult(sessionID string, payload json.RawMessage) error {
	return s.inner.RecordCommandResult(sessionID, payload)
}

func (s *gatedStartSink) RecordCommandUnknown(sessionID string, commandID uint64) error {
	return s.inner.RecordCommandUnknown(sessionID, commandID)
}

func (s *gatedStartSink) RecordFileStart(sessionID string, payload json.RawMessage) error {
	s.wait()
	return s.inner.RecordFileStart(sessionID, payload)
}

func (s *gatedStartSink) RecordFileResult(sessionID string, payload json.RawMessage) error {
	return s.inner.RecordFileResult(sessionID, payload)
}

func (s *gatedStartSink) RecordFileUnknown(sessionID string, fileID uint64) error {
	return s.inner.RecordFileUnknown(sessionID, fileID)
}

// lateAckChain is the real relay handler + real console audit file + real host
// client around a late-ack run.
type lateAckChain struct {
	t         *testing.T
	auditPath string
	handler   *relay.Handler
	sessionID string
	sink      *gatedStartSink
	agent     *agent.Session
}

func newLateAckChain(t *testing.T) *lateAckChain {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	st := relay.NewStore(relay.Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		CodeTTL:       time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	audit, err := console.OpenAuditLog(path, st)
	if err != nil {
		cancel()
		st.Stop()
		t.Fatalf("OpenAuditLog: %v", err)
	}
	sink := &gatedStartSink{inner: audit, release: make(chan struct{})}
	mux, handler := relay.NewHandlerConfigWithHandler(st, relay.HandlerConfig{Audit: sink})
	srv := httptest.NewServer(mux)
	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 5 * time.Second})
	if err != nil {
		cancel()
		st.Stop()
		srv.Close()
		audit.Close()
		t.Fatalf("host.Connect: %v", err)
	}
	sess, ok := st.Get(hostConn.SessionID())
	if !ok {
		t.Fatal("host session missing from the store")
	}
	token, err := st.Approve(sess.ID, sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- host.Serve(ctx, hostConn, host.Options{
			SessionTTL:   time.Minute,
			AuditTimeout: 300 * time.Millisecond,
			SFTP:         host.SFTPSubsystem,
		})
	}()
	agCtx, agCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer agCancel()
	agentSess, err := agent.Connect(agCtx, srv.URL+"/#token="+token)
	if err != nil {
		t.Fatalf("agent.Connect: %v", err)
	}
	t.Cleanup(func() {
		agentSess.Close()
		hostConn.Close()
		srv.Close()
		cancel()
		<-serveErr
		st.Stop()
		audit.Close()
	})
	return &lateAckChain{t: t, auditPath: path, handler: handler, sessionID: sess.ID, sink: sink, agent: agentSess}
}

// settleLine waits for the unknown result the host must report for the late
// start ack. The fixed reason only ever comes from that settle path: the close
// sweep writes unknown lines without a reason and this test never closes the
// session while waiting, so the line proves the settle landed while the
// session was still live.
func (c *lateAckChain) settleLine(kind string) string {
	c.t.Helper()
	needle := `"kind":"` + kind + `-result"`
	reason := `"reason":"审计确认迟到，操作未执行"`
	deadline := time.Now().Add(10 * time.Second)
	for {
		raw, err := os.ReadFile(c.auditPath)
		if err != nil {
			c.t.Fatalf("read audit log: %v", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, needle) && strings.Contains(line, reason) {
				return line
			}
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("no %s settle line with the late-ack reason appeared in the audit file:\n%s", kind, raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *lateAckChain) pendingCount() int {
	return relay.PendingRecordCount(c.handler, c.sessionID)
}

// waitForPendingZero polls until the relay's in-flight bookkeeping for the
// session is empty (the settle result reaches the sink before the entry is
// dropped, so polling only covers the microseconds in between).
func (c *lateAckChain) waitForPendingZero() {
	c.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if c.pendingCount() == 0 {
			return
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("relay pending records never reached zero")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (c *lateAckChain) releaseSink() { close(c.sink.release) }

func auditLineCount(path, needle string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, needle) {
			n++
		}
	}
	return n, nil
}

// TestLateAuditAckSettlesPendingCommandRecord covers item 225/1 end to end for
// the command kind: relay persisted the start but the ack crossed the host's
// audit timeout, so the refused command must still settle the relay record as
// unknown once the late ack lands. Before the fix the record stayed running
// until the session close sweep.
func TestLateAuditAckSettlesPendingCommandRecord(t *testing.T) {
	chain := newLateAckChain(t)

	var out bytes.Buffer
	if exit, err := chain.agent.Exec("echo late-ack", false, &out); err == nil && exit == 0 {
		t.Fatal("exec ran although the audit start was never acked in time")
	}
	chain.releaseSink()

	line := chain.settleLine("command")
	if !strings.Contains(line, `"status":"unknown"`) {
		t.Fatalf("settle line lacks the unknown status: %s", line)
	}
	if n, err := auditLineCount(chain.auditPath, `"kind":"command-start"`); err != nil || n != 1 {
		t.Fatalf("command-start lines = %d (err %v), want 1", n, err)
	}
	chain.waitForPendingZero()

	// The session must stay usable after the settle: the next command runs
	// through the normal two-phase path.
	out.Reset()
	if exit, err := chain.agent.Exec("echo after-settle", false, &out); err != nil || exit != 0 {
		t.Fatalf("exec after the settle failed: exit=%d err=%v", exit, err)
	}
}

// TestLateAuditAckSettlesPendingFileRecord is the file-kind twin: an SFTP push
// refused by the audit timeout must settle the relay's pending file record as
// unknown (keeping dir and path on the line) once the start ack arrives late.
func TestLateAuditAckSettlesPendingFileRecord(t *testing.T) {
	chain := newLateAckChain(t)

	dir := t.TempDir()
	local := filepath.Join(dir, "payload.txt")
	if err := os.WriteFile(local, []byte("late-ack"), 0o600); err != nil {
		t.Fatalf("write local: %v", err)
	}
	remote := filepath.Join(dir, "late.bin")
	if err := chain.agent.Push(local, remote, false); err == nil {
		t.Fatal("push succeeded although the audit start was never acked in time")
	}
	chain.releaseSink()

	line := chain.settleLine("file")
	var rec struct {
		Kind   string `json:"kind"`
		ID     uint64 `json:"id"`
		Dir    string `json:"dir"`
		Path   string `json:"path"`
		Bytes  *int64 `json:"bytes"`
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("settle line is not valid JSON: %v\n%s", err, line)
	}
	if rec.Kind != "file-result" || rec.Dir != "push" || rec.Status != "unknown" ||
		rec.Reason != "审计确认迟到，操作未执行" {
		t.Fatalf("file settle line invalid: %+v", rec)
	}
	// The SFTP wire spelling of the remote path is slash-separated and on
	// Windows carries a leading slash before the drive letter, so compare by
	// base name instead of the native filepath.Join form.
	if base := filepath.Base(remote); !strings.HasSuffix(rec.Path, base) {
		t.Fatalf("file settle line lost the start record's path: want suffix %q, got %q", base, rec.Path)
	}
	if rec.Bytes != nil {
		t.Fatalf("the settle line must not carry a byte count for a transfer that never ran: %s", line)
	}
	if n, err := auditLineCount(chain.auditPath, `"kind":"file-start"`); err != nil || n != 1 {
		t.Fatalf("file-start lines = %d (err %v), want 1", n, err)
	}
	chain.waitForPendingZero()
}
