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
// Injection uses only existing entry points: shortWriteHook forces the short
// write, and moving the audit file aside under a directory of the same name
// makes the path-based os.Truncate rollback fail the way an unwritable target
// would, while the already-open append fd keeps writing to the moved inode.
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

	moved := filepath.Join(dir, "audit.jsonl.moved")
	if err := os.Rename(path, moved); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir decoy: %v", err)
	}

	audit.shortWriteHook = func(raw []byte) (int, error) {
		return audit.file.Write(raw[:len(raw)-2])
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err == nil {
		t.Fatal("a short write whose rollback failed was acknowledged")
	}
	audit.shortWriteHook = nil

	before, err := os.ReadFile(moved)
	if err != nil {
		t.Fatalf("read moved: %v", err)
	}
	if err := audit.RecordCommandStart("s2", startPayload(t, 2, "echo refused")); err == nil {
		t.Fatal("the sink accepted a record after the rollback boundary went untrusted")
	}
	if err := audit.RecordConsoleEvent("login-accepted"); err == nil {
		t.Fatal("console events still pass after the boundary went untrusted")
	}
	after, err := os.ReadFile(moved)
	if err != nil {
		t.Fatalf("read moved after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("further writes landed past the untrusted boundary:\nbefore=%q\nafter=%q", before, after)
	}
	audit.Close()

	// The refusal is per-process: the next open re-scans the file, heals the
	// torn tail (which belongs to an unacknowledged record), and writes flow
	// again. The confirmed first record survives intact.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove decoy dir: %v", err)
	}
	if err := os.Rename(moved, path); err != nil {
		t.Fatalf("restore: %v", err)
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
