package console

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditLogRollbackFailureRefusesFurtherWrites pins the stale-goodEnd
// guard (review R-1, P1): when the roll-back truncate after a short write
// fails, the process can no longer prove where the last complete record ends,
// and every later append would merge onto the torn tail. The sink must enter a
// sticky untrusted state - refuse all further writes without touching the file
// - until the next start load re-establishes the boundary (healTail). Confirmed
// bytes (the first record here) must stay untouched throughout.
//
// Injection uses only existing entry points. shortWriteHook forces the short
// write; making the file read-only afterwards makes the path-based rollback
// os.Truncate fail (it re-opens the path with write intent: EACCES on unix,
// ERROR_ACCESS_DENIED on Windows), while the already-open append handle keeps
// accepting writes because its rights were checked at open time. That also
// matches the real-world shape of this failure: a permission fix or read-only
// remount landing between the torn write and its roll-back.
func TestAuditLogRollbackFailureRefusesFurtherWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo kept")); err != nil {
		t.Fatalf("confirmed start: %v", err)
	}

	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatalf("chmod read-only: %v", err)
	}

	audit.shortWriteHook = func(raw []byte) (int, error) {
		return audit.file.Write(raw[:len(raw)-2])
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err == nil {
		t.Fatal("a short write whose rollback failed was acknowledged")
	}
	audit.shortWriteHook = nil

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after torn write: %v", err)
	}

	if err := audit.RecordCommandStart("s2", startPayload(t, 2, "echo refused")); err == nil {
		t.Fatal("the sink accepted a record after the rollback boundary went untrusted")
	}
	if err := audit.RecordConsoleEvent("login-accepted"); err == nil {
		t.Fatal("console events still pass after the boundary went untrusted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after refusals: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("further writes landed past the untrusted boundary:\nbefore=%q\nafter=%q", before, after)
	}

	// The refusal is per-process: the next open re-scans the file, heals the
	// torn tail (which belongs to an unacknowledged record), and writes flow
	// again. The confirmed first record survives intact.
	audit.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("restore permissions: %v", err)
	}
	reopened, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	cmds := reopened.Commands("s1")
	if len(cmds) != 1 || cmds[0].Text != "echo kept" {
		t.Fatalf("confirmed record lost across the untrusted window: %+v", cmds)
	}
	if got := reopened.Commands("s2"); len(got) != 0 {
		t.Fatalf("the refused record reached the trail: %+v", got)
	}
	if err := reopened.RecordConsoleEvent("logout"); err != nil {
		t.Fatalf("writes after restart: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read final: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if !strings.HasSuffix(line, "}") {
			t.Fatalf("bad line survived the restart heal: %q", line)
		}
	}
}
