package console

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditLogShortWriteRollsBackAndRecovers pins the writer half of item
// 225/7: when a record write lands short - the ENOSPC shape (partial bytes
// with an error) and the contract-violating shape (partial bytes without
// one) - appendToFile must fail AND roll the file back to the last complete
// line, so no torn fragment can merge the next record into itself. Recovery
// then flows: the retried record occupies its own line, and a fresh reload
// sees the record with zero bad lines.
func TestAuditLogShortWriteRollsBackAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}

	// Shape 1: short write with a nil error (io.Writer contract violation).
	audit.shortWriteHook = func(raw []byte) (int, error) {
		return audit.file.Write(raw[:len(raw)-2])
	}
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo torn")); err == nil {
		t.Fatal("a short write was acknowledged")
	}
	audit.shortWriteHook = nil
	if raw, rerr := os.ReadFile(path); rerr != nil || len(raw) != 0 {
		t.Fatalf("the torn fragment survived the rollback: %q (err %v)", raw, rerr)
	}

	// Shape 2: short write with an error (the full-disk shape).
	audit.shortWriteHook = func(raw []byte) (int, error) {
		n, _ := audit.file.Write(raw[:len(raw)-2])
		return n, errors.New("no space left on device")
	}
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo torn")); err == nil {
		t.Fatal("a failing short write was acknowledged")
	}
	audit.shortWriteHook = nil
	if raw, rerr := os.ReadFile(path); rerr != nil || len(raw) != 0 {
		t.Fatalf("the failed write left bytes past the rollback boundary: %q (err %v)", raw, rerr)
	}

	// With space (and the hook) gone, the same record lands whole and the
	// trail recovers on independent lines.
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo intact")); err != nil {
		t.Fatalf("start after the rollback: %v", err)
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err != nil {
		t.Fatalf("result after the rollback: %v", err)
	}
	audit.Close()

	reopened, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	cmds := reopened.Commands("s1")
	if len(cmds) != 1 || cmds[0].Text != "echo intact" || cmds[0].Status != "completed" || cmds[0].Exit != 0 {
		t.Fatalf("records after reload: %+v", cmds)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("the file does not end on a record boundary: %q", raw[max(0, len(raw)-8):])
	}
	bad := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		var probe map[string]any
		if json.Unmarshal([]byte(line), &probe) != nil {
			bad++
		}
	}
	if bad != 0 {
		t.Fatalf("%d bad lines after the rollback-and-recover cycle:\n%s", bad, raw)
	}
}
