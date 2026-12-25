package console

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/relay"
)

func startPayload(t *testing.T, id uint64, text string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"id": id, "text": text})
	if err != nil {
		t.Fatalf("marshal start: %v", err)
	}
	return raw
}

func resultPayload(t *testing.T, id uint64, exit int) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"id": id, "exit": exit})
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	return raw
}

func TestAuditLiveSessionsUseUTC(t *testing.T) {
	zone := time.FixedZone("CST", 8*60*60)
	// The store's janitor reads the injected clock from its own goroutine, so
	// the test clock must be synchronized (fakeClock locks its value).
	clock := &fakeClock{now: time.Date(2026, 12, 16, 18, 19, 21, 0, zone)}
	st := relay.NewStore(relay.Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		JanitorInterval: time.Hour, // keep the background janitor from reaping the pending session before the explicit Close
		Now:             clock.Now,
	})
	defer st.Stop()
	audit, err := OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"), st)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()
	if _, err := st.Register(relay.HostInfo{Hostname: "PC-UTC", HostPubkey: "ssh-ed25519 AAAA utc"}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	records := audit.Sessions()
	if len(records) != 1 {
		t.Fatalf("sessions = %+v, want one live record", records)
	}
	if got := records[0].CreatedAt; got != "2026-12-16T10:19:21Z" {
		t.Fatalf("live CreatedAt = %q, want UTC RFC3339", got)
	}
	clock.Advance(time.Hour)
	if err := st.Close(records[0].SessionID, "ttl"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	records = audit.Sessions()
	if len(records) != 1 {
		t.Fatalf("sessions after close = %+v, want one live record", records)
	}
	if got := records[0].ClosedAt; got != "2026-12-16T11:19:21Z" {
		t.Fatalf("live ClosedAt = %q, want UTC RFC3339", got)
	}
	if got := records[0].State; got != relay.StateClosed {
		t.Fatalf("live State = %q, want closed", got)
	}
	if got := records[0].CloseReason; got != "ttl" {
		t.Fatalf("live CloseReason = %q, want ttl from the explicit Close", got)
	}
}

func TestAuditCommandResultExitZeroIsExplicit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo ok")); err != nil {
		t.Fatalf("command start: %v", err)
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err != nil {
		t.Fatalf("command result: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode line: %v", err)
		}
		if rec["kind"] != "command-result" {
			continue
		}
		exit, ok := rec["exit"]
		if !ok || exit != float64(0) {
			t.Fatalf("exit-0 result line = %v (exit present %v), want an explicit 0", rec, ok)
		}
		return
	}
	t.Fatal("command-result line missing")
}

func TestAuditLoadsLegacyResultWithoutExitAsZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := `{"kind":"command-start","session_id":"s1","id":1,"text":"echo old","ts":"2026-12-16T00:00:00Z"}` + "\n" +
		`{"kind":"command-result","session_id":"s1","id":1,"status":"completed","ts":"2026-12-16T00:00:01Z"}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()
	cmds := audit.Commands("s1")
	if len(cmds) != 1 || cmds[0].Status != "completed" || cmds[0].Exit != 0 {
		t.Fatalf("legacy result = %+v, want completed/exit 0", cmds)
	}
}

// TestAuditCommandStartReplayIsIdempotent pins the design contract
// (docs/2026-12-15-remote-ops-tunnel-design.md): a repeated command start with
// the same request fingerprint is idempotent - accepted, no second record, the
// in-flight entry untouched - while a different request under the same id is a
// conflict and stays refused.
func TestAuditCommandStartReplayIsIdempotent(t *testing.T) {
	st := relay.NewStore(relay.Config{SessionTTL: 60, TokenTTL: 60, ExternalURL: consoleExternalURL})
	defer st.Stop()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, st)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("identical start replay: %v, want the idempotent ack", err)
	}
	if cmd1 := audit.Commands("s1"); len(cmd1) != 1 || cmd1[0].Status != "running" {
		t.Fatalf("identical replay disturbed the in-flight record: %+v", cmd1)
	}
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo other")); err == nil {
		t.Fatal("same id with different text was accepted")
	}
	if cmd1 := audit.Commands("s1"); len(cmd1) != 1 || cmd1[0].Text != "echo hi" {
		t.Fatalf("conflicting start changed the record: %+v", cmd1)
	}

	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err != nil {
		t.Fatalf("result: %v", err)
	}
	// An identical result replay is idempotent but leaves a console warning.
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err != nil {
		t.Fatalf("identical result replay: %v", err)
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 3)); err == nil {
		t.Fatal("conflicting result exit was accepted")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	text := string(raw)
	if n := strings.Count(text, `"kind":"command-start"`); n != 1 {
		t.Fatalf("command-start lines = %d, want 1 (the replay adds none)", n)
	}
	if n := strings.Count(text, `"event":"command-start-conflict"`); n != 1 {
		t.Fatalf("command-start-conflict lines = %d, want 1", n)
	}
	if n := strings.Count(text, `"event":"command-start-replay"`); n != 0 {
		t.Fatalf("command-start-replay lines = %d, want 0 (the idempotent replay writes nothing)", n)
	}
}

func fileStartPayload(t *testing.T, id uint64, dir, path string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"kind": "file", "phase": "start", "id": id, "dir": dir, "path": path})
	if err != nil {
		t.Fatalf("marshal file start: %v", err)
	}
	return raw
}

func fileResultPayload(t *testing.T, id uint64, dir, path string, bytes int64, sha, status string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"kind": "file", "phase": "result", "id": id, "dir": dir, "path": path,
		"bytes": bytes, "sha256": sha, "status": status,
	})
	if err != nil {
		t.Fatalf("marshal file result: %v", err)
	}
	return raw
}

func TestAuditLogFileTransfers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "push", "/srv/data.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	// The identical request is an idempotent retry (design: identity bound to
	// content), not a violation; TestAuditFileStartReplayIdempotentNoSecondLine
	// pins the full replay matrix.
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "push", "/srv/data.bin")); err != nil {
		t.Fatalf("identical file start replay: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 2, "push", "/srv/data.bin", 4096, sha, "completed")); err != nil {
		t.Fatalf("file result: %v", err)
	}
	// An identical result replay is idempotent; a different outcome conflicts.
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 2, "push", "/srv/data.bin", 4096, sha, "completed")); err != nil {
		t.Fatalf("identical file result replay: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 2, "push", "/srv/data.bin", 1, sha, "completed")); err == nil {
		t.Fatal("conflicting file result bytes were accepted")
	}
	if err := audit.RecordFileUnknown("s1", 3); err != nil {
		t.Fatalf("file unknown: %v", err)
	}

	files := audit.Files("s1")
	if len(files) != 2 {
		t.Fatalf("files = %+v, want 2 records", files)
	}
	first := files[0]
	if first.ID != 2 || first.Dir != "push" || first.Path != "/srv/data.bin" || first.Bytes != 4096 || first.SHA256 != sha || first.Status != "completed" {
		t.Fatalf("first file record = %+v", first)
	}
	if got := first.SHA256Short(); got != sha[:16] {
		t.Fatalf("sha256 short = %q, want %q", got, sha[:16])
	}
	if second := files[1]; second.ID != 3 || second.Status != "unknown" {
		t.Fatalf("unknown file record = %+v", second)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	for _, want := range []string{`"kind":"file-start"`, `"kind":"file-result"`, `"path":"/srv/data.bin"`, `"sha256":"` + sha + `"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("audit JSONL missing %q", want)
		}
	}

	reopened, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("reopen audit: %v", err)
	}
	defer reopened.Close()
	if files := reopened.Files("s1"); len(files) != 2 || files[0].SHA256 != sha {
		t.Fatalf("reloaded file records = %+v", files)
	}
}

func TestAuditLogFileTransferLargeFileSkippedHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "pull", "/srv/big.img")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"kind": "file", "phase": "result", "id": 1, "dir": "pull", "path": "/srv/big.img",
		"bytes": int64(512 << 20), "sha256_skipped": "超过 256 MiB", "status": "completed",
	})
	if err := audit.RecordFileResult("s1", raw); err != nil {
		t.Fatalf("file result: %v", err)
	}
	files := audit.Files("s1")
	if len(files) != 1 || files[0].SHA256Skipped != "超过 256 MiB" || files[0].Status != "completed" {
		t.Fatalf("file record = %+v", files)
	}
	if got := files[0].SHA256Short(); !strings.Contains(got, "未计算") || !strings.Contains(got, "256 MiB") {
		t.Fatalf("sha256 short for skipped hash = %q", got)
	}
}

func TestAuditLogZeroByteResultAndUnknownLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	// An empty file's successful result must still carry a bytes field.
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/empty.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 1, "push", "/srv/empty.bin", 0, "", "completed")); err != nil {
		t.Fatalf("file result: %v", err)
	}
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "pull", "/srv/interrupted.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	if err := audit.RecordFileUnknown("s1", 2); err != nil {
		t.Fatalf("file unknown: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var zeroLine, unknownLine map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode line: %v", err)
		}
		if rec["kind"] != "file-result" {
			continue
		}
		switch rec["id"] {
		case float64(1):
			zeroLine = rec
		case float64(2):
			unknownLine = rec
		}
	}
	if zeroLine == nil {
		t.Fatal("zero-byte result line missing")
	}
	if bytes, ok := zeroLine["bytes"]; !ok || bytes != float64(0) {
		t.Fatalf("zero-byte result bytes = %v (present %v), want an explicit 0", bytes, ok)
	}
	if zeroLine["status"] != "completed" {
		t.Fatalf("zero-byte result status = %v", zeroLine["status"])
	}
	if unknownLine == nil {
		t.Fatal("unknown result line missing")
	}
	if unknownLine["status"] != "unknown" || unknownLine["dir"] != "pull" || unknownLine["path"] != "/srv/interrupted.bin" {
		t.Fatalf("unknown result line = %v, want dir/path copied from the start", unknownLine)
	}
}

// TestAuditFileStartReplayIdempotentNoSecondLine mirrors the command-side
// contract for file records: the same dir/path/target under a repeated id is
// acknowledged idempotently without a second line and without clearing the
// in-flight entry; a different request conflicts; once the record has settled,
// even an identical start is a violation again.
func TestAuditFileStartReplayIdempotentNoSecondLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/x")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/x")); err != nil {
		t.Fatalf("identical file start replay: %v, want the idempotent ack", err)
	}
	if files := audit.Files("s1"); len(files) != 1 || files[0].Status != "running" {
		t.Fatalf("identical replay disturbed the in-flight record: %+v", files)
	}
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/y")); err == nil {
		t.Fatal("same id with a different path was accepted")
	}
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "pull", "/srv/x")); err == nil {
		t.Fatal("same id with a different dir was accepted")
	}

	if err := audit.RecordFileResult("s1", fileResultPayload(t, 1, "push", "/srv/x", 3, "ab", "completed")); err != nil {
		t.Fatalf("file result: %v", err)
	}
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/x")); err == nil {
		t.Fatal("a settled record must not accept even an identical start replay")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	text := string(raw)
	if n := strings.Count(text, `"kind":"file-start"`); n != 1 {
		t.Fatalf("file-start lines = %d, want 1", n)
	}
	if n := strings.Count(text, `"event":"file-start-conflict"`); n != 2 {
		t.Fatalf("file-start-conflict lines = %d, want 2", n)
	}
	if n := strings.Count(text, `"event":"file-start-replay"`); n != 1 {
		t.Fatalf("file-start-replay lines = %d, want 1 (the post-settle attempt)", n)
	}
}

func TestFileRecordLabels(t *testing.T) {
	unknown := FileRecord{Dir: "pull", Status: "unknown"}
	if got := unknown.BytesLabel(); got != "-" {
		t.Fatalf("unknown bytes label = %q, want -", got)
	}
	if got := unknown.SHA256Short(); got != "-" {
		t.Fatalf("unknown sha label = %q, want -", got)
	}
	if got := unknown.StatusLabel(); got != "结果未知" {
		t.Fatalf("unknown status label = %q", got)
	}
	empty := FileRecord{Dir: "push", Status: "completed", BytesSet: true}
	if got := empty.BytesLabel(); got != "0" {
		t.Fatalf("zero-byte label = %q, want 0", got)
	}
	cmd := FileRecord{Dir: "remove", Status: "completed"}
	if got := cmd.BytesLabel(); got != "-" {
		t.Fatalf("file command bytes label = %q, want -", got)
	}
	if got := cmd.SHA256Short(); got != "-" {
		t.Fatalf("file command sha label = %q, want -", got)
	}
	if got := (FileRecord{Dir: "rw"}).DirLabel(); got != "读写" {
		t.Fatalf("rw label = %q", got)
	}
	for dir, want := range map[string]string{
		"remove":   "删除",
		"rmdir":    "删除目录",
		"rename":   "改名",
		"truncate": "截断",
		"symlink":  "符号链接",
		"link":     "硬链接",
	} {
		if got := (FileRecord{Dir: dir}).DirLabel(); got != want {
			t.Errorf("dir %q label = %q, want %q", dir, got, want)
		}
	}
	renamed := FileRecord{Path: "/srv/a.bin", Target: "/srv/b.bin"}
	if got := renamed.PathLabel(); got != "/srv/a.bin → /srv/b.bin" {
		t.Fatalf("rename path label = %q", got)
	}
	if got := (FileRecord{Path: "/srv/a.bin"}).PathLabel(); got != "/srv/a.bin" {
		t.Fatalf("plain path label = %q", got)
	}
}

// TestAuditOpenSettlesRunningRecords covers a relay that died (or was killed)
// with commands or transfers in flight: reopening the log must append an
// unknown result for each and close the session, so no record stays running
// forever.
func TestAuditOpenSettlesRunningRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	first, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	if err := first.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("command start: %v", err)
	}
	renameStart, err := json.Marshal(map[string]any{"kind": "file", "phase": "start", "id": 2, "dir": "rename", "path": "/srv/data.bin", "target": "/srv/data-moved.bin"})
	if err != nil {
		t.Fatalf("marshal rename start: %v", err)
	}
	if err := first.RecordFileStart("s1", renameStart); err != nil {
		t.Fatalf("file start: %v", err)
	}
	first.OnSessionEvent(relay.Session{ID: "s1", Hostname: "PC-TEST", State: relay.StateActive}, "created")
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	// Deferred so failing assertions below still close the handle before
	// TempDir cleanup: on Windows an open audit.jsonl fails RemoveAll.
	defer reopened.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if n := strings.Count(string(raw), `"status":"unknown"`); n != 2 {
		t.Fatalf("unknown result lines = %d, want 2", n)
	}
	if n := strings.Count(string(raw), `"reason":"relay-restart"`); n != 3 {
		t.Fatalf("relay-restart lines = %d, want 3 (two unknowns and one session close)", n)
	}
	// The settlement line itself must carry the rename target: asserting only
	// the in-memory record stays green if settleRunning forgets to copy Target
	// onto the result it appends, and the raw JSONL is what later readers and
	// log shipping see.
	var settled map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal audit line %q: %v", line, err)
		}
		if rec["kind"] == "file-result" && rec["id"] == float64(2) && rec["status"] == "unknown" {
			settled = rec
		}
	}
	if settled == nil {
		t.Fatalf("no file-result unknown line for id 2 in %s", raw)
	}
	for field, want := range map[string]string{"dir": "rename", "path": "/srv/data.bin", "target": "/srv/data-moved.bin"} {
		if got, _ := settled[field].(string); got != want {
			t.Fatalf("settled unknown %s = %q, want %q (line %v)", field, got, want, settled)
		}
	}
	if got, _ := settled["session_id"].(string); got != "s1" {
		t.Fatalf("settled unknown session_id = %q, want s1", got)
	}

	cmds := reopened.Commands("s1")
	if len(cmds) != 1 || cmds[0].Status != "unknown" {
		t.Fatalf("command after restart = %+v, want one unknown record", cmds)
	}
	files := reopened.Files("s1")
	if len(files) != 1 || files[0].Status != "unknown" || files[0].Dir != "rename" || files[0].Path != "/srv/data.bin" || files[0].Target != "/srv/data-moved.bin" {
		t.Fatalf("file after restart = %+v, want one unknown record with dir/path/target", files)
	}
	var closed AuditRecord
	found := false
	for _, sess := range reopened.Sessions() {
		if sess.SessionID == "s1" {
			closed, found = sess, true
		}
	}
	if !found || closed.State != relay.StateClosed || closed.CloseReason != "relay-restart" {
		t.Fatalf("session after restart = %+v, want closed/relay-restart", closed)
	}

	// A second open must not append duplicate settlements.
	again, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	again.Close()
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit again: %v", err)
	}
	if n := strings.Count(string(raw), `"status":"unknown"`); n != 2 {
		t.Fatalf("unknown result lines after second open = %d, want 2", n)
	}
}

// TestAuditLoadSkipsOverlongLine pins that one over-long line in the append-only
// audit file does not fail the whole load: the line is skipped (and logged),
// the records around it still load, and the stream stays aligned to the next
// record boundary.
func TestAuditLoadSkipsOverlongLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	before := `{"kind":"command-start","session_id":"s1","id":1,"text":"echo before","ts":"2026-12-16T00:00:00Z"}` + "\n"
	overlong := `{"kind":"command-start","session_id":"s1","id":2,"text":"` + strings.Repeat("x", maxAuditLineBytes) + `"}` + "\n"
	after := `{"kind":"command-result","session_id":"s1","id":1,"status":"completed","exit":3,"ts":"2026-12-16T00:00:01Z"}` + "\n"
	if err := os.WriteFile(path, []byte(before+overlong+after), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog with an over-long line: %v", err)
	}
	defer audit.Close()

	cmds := audit.Commands("s1")
	if len(cmds) != 1 || cmds[0].ID != 1 || cmds[0].Status != "completed" || cmds[0].Exit != 3 {
		t.Fatalf("commands after load = %+v, want only id 1 completed with exit 3", cmds)
	}
	if !strings.Contains(logged.String(), "skipped") {
		t.Fatalf("over-long line was not logged as skipped: %q", logged.String())
	}
}

// TestAuditLoadKeepsDirPathFromEarlyFileResult covers JSONL where a result is
// loaded before its start (for example an out-of-order merge): the record must
// still show the direction and path carried by the result line.
func TestAuditLoadKeepsDirPathFromEarlyFileResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	line := `{"kind":"file-result","session_id":"s9","id":4,"dir":"push","path":"/srv/out.bin","bytes":5,"status":"completed","ts":"2026-12-16T00:00:00Z"}` + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()
	files := audit.Files("s9")
	if len(files) != 1 {
		t.Fatalf("files = %+v", files)
	}
	if files[0].Dir != "push" || files[0].Path != "/srv/out.bin" || files[0].Bytes != 5 || files[0].Status != "completed" {
		t.Fatalf("early result record = %+v, want dir/path/bytes/status preserved", files[0])
	}
}

// TestReclaimDropsClosedSessionTables covers memory reclamation: once a
// session has been closed for the retention window, its command and transfer
// tables are dropped instead of growing without bound.
func TestReclaimDropsClosedSessionTables(t *testing.T) {
	audit, err := OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	audit.now = func() time.Time { return base }
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("command start: %v", err)
	}
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "pull", "/srv/old.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	audit.OnSessionEvent(relay.Session{ID: "s1", Hostname: "PC-TEST", State: relay.StateClosed, CloseReason: "agent-quit"}, "closed")

	audit.Reclaim(base.Add(relay.DefaultClosedRetention - time.Second))
	if len(audit.Commands("s1")) != 1 || len(audit.Files("s1")) != 1 {
		t.Fatal("reclaim dropped records before the retention window elapsed")
	}
	audit.Reclaim(base.Add(relay.DefaultClosedRetention))
	if len(audit.Commands("s1")) != 0 || len(audit.Files("s1")) != 0 {
		t.Fatal("reclaim kept command/transfer tables past the retention window")
	}
	for _, sess := range audit.Sessions() {
		if sess.SessionID == "s1" {
			t.Fatal("reclaim kept the closed session row")
		}
	}
}

// TestAuditLogFileCommandRecords covers destructive FileCmd records: a rename
// keeps its target, the result has no byte count, and an interrupted operation
// becomes unknown with dir/path still attached.
func TestAuditLogFileCommandRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	cmdStart := func(id uint64, dir, p, target string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"kind": "file", "phase": "start", "id": id, "dir": dir, "path": p, "target": target})
		if err != nil {
			t.Fatalf("marshal start: %v", err)
		}
		return raw
	}
	cmdResult := func(id uint64, dir, p, target, status string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"kind": "file", "phase": "result", "id": id, "dir": dir, "path": p, "target": target, "status": status})
		if err != nil {
			t.Fatalf("marshal result: %v", err)
		}
		return raw
	}

	if err := audit.RecordFileStart("s1", cmdStart(5, "rename", "/srv/a.bin", "/srv/b.bin")); err != nil {
		t.Fatalf("rename start: %v", err)
	}
	if err := audit.RecordFileResult("s1", cmdResult(5, "rename", "/srv/a.bin", "/srv/b.bin", "completed")); err != nil {
		t.Fatalf("rename result: %v", err)
	}
	if err := audit.RecordFileStart("s2", cmdStart(1, "remove", "/srv/x.bin", "")); err != nil {
		t.Fatalf("remove start: %v", err)
	}
	if err := audit.RecordFileUnknown("s2", 1); err != nil {
		t.Fatalf("remove unknown: %v", err)
	}

	files := audit.Files("s1")
	if len(files) != 1 {
		t.Fatalf("s1 files = %+v", files)
	}
	renamed := files[0]
	if renamed.Dir != "rename" || renamed.Path != "/srv/a.bin" || renamed.Target != "/srv/b.bin" || renamed.Status != "completed" {
		t.Fatalf("rename record = %+v", renamed)
	}
	if renamed.BytesSet || renamed.BytesLabel() != "-" || renamed.SHA256Short() != "-" {
		t.Fatalf("rename byte/checksum labels = %q/%q (set %v), want -/-", renamed.BytesLabel(), renamed.SHA256Short(), renamed.BytesSet)
	}
	if got := renamed.PathLabel(); got != "/srv/a.bin → /srv/b.bin" {
		t.Fatalf("rename path label = %q", got)
	}
	interrupted := audit.Files("s2")
	if len(interrupted) != 1 || interrupted[0].Dir != "remove" || interrupted[0].Path != "/srv/x.bin" || interrupted[0].Status != "unknown" {
		t.Fatalf("interrupted remove record = %+v", interrupted)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode line: %v", err)
		}
		if rec["kind"] != "file-result" {
			continue
		}
		if _, present := rec["bytes"]; present {
			t.Fatalf("file command result carries bytes: %v", rec)
		}
	}
}

// TestAuditRetentionFollowsStoreConfig pins the retention alignment: the
// console reclamation window comes from the store's configurable
// ClosedRetention, not from a hard-coded default.
func TestAuditRetentionFollowsStoreConfig(t *testing.T) {
	st := relay.NewStore(relay.Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		ClosedRetention: 2 * time.Hour,
	})
	defer st.Stop()

	audit, err := OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"), st)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()
	if audit.retention != 2*time.Hour {
		t.Fatalf("retention from OpenAuditLog = %v, want 2h", audit.retention)
	}

	// The SetStore path (used by cmd/server after opening the log) aligns too.
	later, err := OpenAuditLog(filepath.Join(t.TempDir(), "later.jsonl"), nil)
	if err != nil {
		t.Fatalf("OpenAuditLog later: %v", err)
	}
	defer later.Close()
	later.SetStore(st)
	if later.retention != 2*time.Hour {
		t.Fatalf("retention from SetStore = %v, want 2h", later.retention)
	}

	// Behavioural check: a session closed ten minutes ago survives a sweep
	// that would have dropped it under the five-minute default.
	base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	later.now = func() time.Time { return base }
	if err := later.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("command start: %v", err)
	}
	later.OnSessionEvent(relay.Session{ID: "s1", State: relay.StateClosed, CloseReason: "agent-quit"}, "closed")
	later.Reclaim(base.Add(10 * time.Minute))
	if got := len(later.Commands("s1")); got != 1 {
		t.Fatalf("records reclaimed under the store's 2h retention: %d left", got)
	}
}

// fileResultPayloadWithReason is the payload a host sends for a failed
// transfer: the reason names the failure of the operation.
func fileResultPayloadWithReason(t *testing.T, id uint64, dir, path, status, reason string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"kind": "file", "phase": "result", "id": id, "dir": dir, "path": path,
		"bytes": 0, "status": status, "reason": reason,
	})
	if err != nil {
		t.Fatalf("marshal file result: %v", err)
	}
	return raw
}

// TestAuditLogFileResultRecordsReason covers the audit gap found on the
// acceptance machine: a failed transfer was recorded as "failed" without ever
// saying why. The reason belongs in the JSONL line and in the record the
// console renders. This test pins the sink's parsing struct: RecordFileResult
// decodes and re-encodes the payload, so a field the struct does not name is
// dropped before it reaches the file; relay-side forwarding is pinned by
// TestFileAuditReasonReachesSinkUntouched in internal/relay.
func TestAuditLogFileResultRecordsReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	const reason = "open /srv/missing.bin: file does not exist"
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 5, "pull", "/srv/missing.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayloadWithReason(t, 5, "pull", "/srv/missing.bin", "failed", reason)); err != nil {
		t.Fatalf("file result: %v", err)
	}

	files := audit.Files("s1")
	if len(files) != 1 {
		t.Fatalf("files = %+v, want one record", files)
	}
	if files[0].Reason != reason {
		t.Fatalf("record reason = %q, want %q", files[0].Reason, reason)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(raw), `"reason":"`+reason+`"`) {
		t.Fatalf("audit JSONL missing the reason: %s", raw)
	}

	// An identical replay stays idempotent.
	if err := audit.RecordFileResult("s1", fileResultPayloadWithReason(t, 5, "pull", "/srv/missing.bin", "failed", reason)); err != nil {
		t.Fatalf("identical file result replay: %v", err)
	}
	// The same outcome with a different reason is a conflict, not a replay.
	if err := audit.RecordFileResult("s1", fileResultPayloadWithReason(t, 5, "pull", "/srv/missing.bin", "failed", "open /srv/missing.bin: permission denied")); err == nil {
		t.Fatal("file result with a different reason was accepted")
	}

	final, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(final), "file-result-replay") {
		t.Fatalf("audit JSONL missing the replay marker: %s", final)
	}
	if !strings.Contains(string(final), "file-result-conflict") {
		t.Fatalf("audit JSONL missing the conflict marker: %s", final)
	}
	// One file-result line: the replay and the conflict must not write a
	// second result for the same id.
	if got := strings.Count(string(final), `"kind":"file-result"`); got != 1 {
		t.Fatalf("file-result lines = %d, want 1: %s", got, final)
	}
}

// TestAuditLogFileResultWithoutReasonStaysValid covers an older host that does
// not report a reason: the payload is still a valid record, and its replay
// stays idempotent.
func TestAuditLogFileResultWithoutReasonStaysValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordFileStart("s1", fileStartPayload(t, 6, "pull", "/srv/data.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 6, "pull", "/srv/data.bin", 10, "", "completed")); err != nil {
		t.Fatalf("file result without a reason: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 6, "pull", "/srv/data.bin", 10, "", "completed")); err != nil {
		t.Fatalf("file result replay without a reason: %v", err)
	}
	files := audit.Files("s1")
	if len(files) != 1 || files[0].Reason != "" {
		t.Fatalf("file records = %+v, want one record without a reason", files)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(string(raw), `"reason"`) {
		t.Fatalf("audit JSONL grew a reason for a host that reported none: %s", raw)
	}
}

// TestAuditCommandUnknownResultWithReason pins the host-reported interrupted
// command outcome: an unknown result arrives as a command-result payload with
// status "unknown" and a reason and no exit code. The console records status
// unknown + reason (no exit), shows it as 结果未知 with the reason on the audit
// page, replays idempotently and refuses a conflicting outcome for the same id.
func TestAuditCommandUnknownResultWithReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "sleep 30")); err != nil {
		t.Fatalf("command start: %v", err)
	}
	unknownPayload, _ := json.Marshal(map[string]any{
		"kind": "command", "phase": "result", "id": 1, "status": "unknown", "reason": "命令被中断",
	})
	if err := audit.RecordCommandResult("s1", unknownPayload); err != nil {
		t.Fatalf("unknown result: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode line: %v", err)
		}
		if rec["kind"] != "command-result" {
			continue
		}
		found = true
		if rec["status"] != "unknown" || rec["reason"] != "命令被中断" {
			t.Fatalf("unknown result line = %v, want status unknown + reason", rec)
		}
		if _, hasExit := rec["exit"]; hasExit {
			t.Fatalf("unknown result line carries exit: %v", rec)
		}
	}
	if !found {
		t.Fatal("command-result line missing")
	}
	cmds := audit.Commands("s1")
	if len(cmds) != 1 || cmds[0].Status != "unknown" || cmds[0].Reason != "命令被中断" {
		t.Fatalf("Commands = %+v, want status unknown with reason", cmds)
	}
	if got := cmds[0].StatusLabel(); got != "结果未知" {
		t.Fatalf("StatusLabel = %q, want 结果未知", got)
	}
	if got := cmds[0].ExitLabel(); got != "-" {
		t.Fatalf("ExitLabel = %q, want -", got)
	}
	if got := cmds[0].ReasonLabel(); got != "命令被中断" {
		t.Fatalf("ReasonLabel = %q, want 命令被中断", got)
	}

	// Identical replay is idempotent; a completed outcome for the same id is a
	// conflict.
	if err := audit.RecordCommandResult("s1", unknownPayload); err != nil {
		t.Fatalf("identical unknown replay: %v", err)
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err == nil {
		t.Fatal("completed result after an unknown result was accepted")
	}
}

// TestAuditSinkSanitizesHostReason pins the sink-side fallback for the
// host-reported reason: even a payload that reached the sink without the
// relay's entry cleanup is stored with format characters dropped and the text
// bounded to the shared 200-byte budget, in both the JSONL line and the
// in-memory record the console renders.
func TestAuditSinkSanitizesHostReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("command start: %v", err)
	}
	cmdReason := "disk\n\tfail‮" + strings.Repeat("x", 300)
	cmdResult, err := json.Marshal(map[string]any{"id": 1, "status": "unknown", "reason": cmdReason})
	if err != nil {
		t.Fatalf("marshal command result: %v", err)
	}
	if err := audit.RecordCommandResult("s1", cmdResult); err != nil {
		t.Fatalf("command result: %v", err)
	}

	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "push", "/srv/x")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	fileReason := "传输‮失败" + strings.Repeat("y", 300)
	fileResult, err := json.Marshal(map[string]any{"id": 2, "dir": "push", "path": "/srv/x", "status": "failed", "reason": fileReason})
	if err != nil {
		t.Fatalf("marshal file result: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResult); err != nil {
		t.Fatalf("file result: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode line: %v", err)
		}
		reason, _ := rec["reason"].(string)
		switch rec["kind"] {
		case "command-result":
			got["command"] = reason
		case "file-result":
			got["file"] = reason
		}
	}
	for name, reason := range got {
		if strings.Contains(reason, "‮") || strings.ContainsAny(reason, "\n\t") {
			t.Fatalf("%s reason = %q, want format/control characters dropped", name, reason)
		}
		if len(reason) > 200 || !strings.HasSuffix(reason, "…（已截断）") {
			t.Fatalf("%s reason = %q, want the 200-byte truncated text", name, reason)
		}
	}
	if _, ok := got["command"]; !ok {
		t.Fatal("command-result line missing")
	}
	if _, ok := got["file"]; !ok {
		t.Fatal("file-result line missing")
	}
	if cmds := audit.Commands("s1"); len(cmds) != 1 || strings.Contains(cmds[0].Reason, "‮") || len(cmds[0].Reason) > 200 {
		t.Fatalf("in-memory command reason = %+v, want the sanitized text", cmds)
	}
	if files := audit.Files("s1"); len(files) != 1 || strings.Contains(files[0].Reason, "‮") || len(files[0].Reason) > 200 {
		t.Fatalf("in-memory file reason = %+v, want the sanitized text", files)
	}
}

// TestAuditLogUnknownFileResultHasNoBytes covers B11: a host-reported unknown
// file result (interrupted transfer) must be written without a bytes field,
// matching RecordFileUnknown (relay-side settlement) and the README wording
// ("不带 bytes/sha256"). Before the fix RecordFileResult stamped "bytes":0 on
// any transfer-direction result, unknown included.
func TestAuditLogUnknownFileResultHasNoBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/interrupted.bin")); err != nil {
		t.Fatalf("file start: %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"kind": "file", "phase": "result", "id": 1, "dir": "push", "path": "/srv/interrupted.bin",
		"status": "unknown", "reason": "传输被中断",
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if err := audit.RecordFileResult("s1", raw); err != nil {
		t.Fatalf("file result: %v", err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var line map[string]any
	for _, l := range strings.Split(string(content), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("decode line: %v", err)
		}
		if rec["kind"] == "file-result" {
			line = rec
		}
	}
	if line == nil {
		t.Fatal("file-result line missing")
	}
	if line["status"] != "unknown" || line["reason"] != "传输被中断" {
		t.Fatalf("unknown result line = %v, want status unknown and the reason", line)
	}
	if _, ok := line["bytes"]; ok {
		t.Fatalf("unknown result line carries bytes: %v", line["bytes"])
	}
	files := audit.Files("s1")
	if len(files) != 1 || files[0].BytesSet || files[0].BytesLabel() != "-" {
		t.Fatalf("unknown file record = %+v, want no bytes set and label -", files)
	}
}

// TestAuditSlowFlushDoesNotBlockOtherSessions pins the per-session audit
// ordering: one session's fsync held in flight (a slow disk) must not stop
// another session's record from being appended, fsynced and applied. The
// sink's file lock only covers the write itself; each session waits for its
// own flush.
func TestAuditSlowFlushDoesNotBlockOtherSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	// Only the first flush is held: that is session A's start record.
	held := make(chan struct{})
	release := make(chan struct{})
	// Release is idempotent and deferred: every t.Fatal below can happen
	// while the held flush is still parked on release, and the released hook
	// must not depend on which assertion path unwinds the test.
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	var flushes atomic.Int32
	a.fsyncHook = func() {
		if flushes.Add(1) != 1 {
			return
		}
		close(held)
		<-release
	}

	payloadA := startPayload(t, 1, "echo a")
	payloadB := startPayload(t, 1, "echo b")
	doneA := make(chan error, 1)
	go func() { doneA <- a.RecordCommandStart("sess-a", payloadA) }()
	select {
	case <-held:
	case <-time.After(3 * time.Second):
		t.Fatal("session A never reached its flush")
	}

	doneB := make(chan error, 1)
	go func() { doneB <- a.RecordCommandStart("sess-b", payloadB) }()
	select {
	case err := <-doneB:
		if err != nil {
			t.Fatalf("session B record: %v", err)
		}
	case <-time.After(2 * time.Second):
		unblock()
		t.Fatal("session B waited for session A's slow flush")
	}

	unblock()
	select {
	case err := <-doneA:
		if err != nil {
			t.Fatalf("session A record after release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session A's record never completed after the flush was released")
	}

	// Both records are in the file: session B's line was written and flushed
	// while session A's flush was still held.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit file holds %d lines, want 2: %q", len(lines), raw)
	}
	for i, want := range []string{`"session_id":"sess-a"`, `"session_id":"sess-b"`} {
		if !strings.Contains(lines[i], want) {
			t.Fatalf("audit line %d = %q, want it to contain %s", i, lines[i], want)
		}
		if !strings.Contains(lines[i], `"kind":"command-start"`) {
			t.Fatalf("audit line %d = %q, want a command-start record", i, lines[i])
		}
	}
}

// TestAuditSettleRunningDoesNotRewriteDirtyHostname pins F12: the load path
// sanitises a legacy hostname in memory, but settleRunning rewrites each open
// session as a close line. If the settlement copies rec.Hostname verbatim,
// that dirty value lands in audit.jsonl again: the page test stays green
// because render/sanitize runs again, yet every restart re-dirties the file
// shipped to log collectors. Assert both the rewritten line and the in-memory
// session after settlement.
func TestAuditSettleRunningDoesNotRewriteDirtyHostname(t *testing.T) {
	const dirty = "PC‮evil"
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := `{"kind":"session","session_id":"s1","hostname":"` + dirty + `","state":"active","event":"registered","ts":"2026-12-15T12:00:00Z"}` + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var settled map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal line %q: %v", line, err)
		}
		if rec["kind"] == "session" && rec["event"] == "closed" && rec["reason"] == "relay-restart" {
			settled = rec
		}
	}
	if settled == nil {
		t.Fatalf("no restart settlement line in %s", raw)
	}
	if got, _ := settled["hostname"].(string); got != "PCevil" {
		t.Fatalf("settled hostname = %q, want the sanitised text", got)
	}
	// The settlement line must not be a new source of dirty text. The legacy
	// input line is allowed to keep its original bytes (we do not rewrite
	// history); every line written by this process must be clean.
	var appended []byte
	if idx := strings.Index(string(raw), "\n"); idx >= 0 {
		appended = raw[idx+1:]
	}
	if strings.Contains(string(appended), "‮") {
		t.Fatalf("restart settlement re-dirtied audit.jsonl: %s", appended)
	}
	sessions := audit.Sessions()
	if len(sessions) != 1 || strings.Contains(sessions[0].Hostname, "‮") {
		t.Fatalf("session after settlement = %+v, want the hostname sanitised in memory too", sessions)
	}
}
