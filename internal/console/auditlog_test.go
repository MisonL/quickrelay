package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestAuditRejectsDuplicatedCommandPairs(t *testing.T) {
	st := relay.NewStore(relay.Config{SessionTTL: 60, TokenTTL: 60, ExternalURL: consoleExternalURL})
	defer st.Stop()
	audit, err := OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"), st)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err == nil {
		t.Fatal("duplicate start was accepted")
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
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "push", "/srv/data.bin")); err == nil {
		t.Fatal("duplicate file start was accepted")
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
