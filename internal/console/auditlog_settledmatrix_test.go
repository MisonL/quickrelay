package console

import (
	"path/filepath"
	"testing"
)

// TestAuditCommandStartSettledMatrix pins review D-3 (P2): the command side
// wrote command-start-replay unconditionally once settled, ignoring content,
// while the file side already distinguishes same-content replay from
// different-content conflict. Align the command side to the file side: settled +
// same fingerprint stays command-start-replay; settled + different fingerprint
// writes command-start-conflict. Both combinations were untested.
func TestAuditCommandStartSettledMatrix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer audit.Close()

	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 1, 0)); err != nil {
		t.Fatalf("result: %v", err)
	}

	// settled + same fingerprint: still refused, marked replay.
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "echo hi")); err == nil {
		t.Fatal("settled same-fingerprint start was acked")
	}
	// settled + different fingerprint: refused AND marked as a content
	// conflict, matching the unsettled and file-side behavior.
	if err := audit.RecordCommandStart("s1", startPayload(t, 1, "rm -rf /")); err == nil {
		t.Fatal("settled different-fingerprint start was acked")
	}

	lines := auditLines(t, path)
	replays, conflicts := 0, 0
	for _, m := range lines {
		if m["kind"] != "console" {
			continue
		}
		switch m["event"] {
		case "command-start-replay":
			replays++
		case "command-start-conflict":
			conflicts++
		}
	}
	if replays != 1 || conflicts != 1 {
		t.Fatalf("settled matrix markers: replay=%d conflict=%d, want 1 and 1 (settled+different content is a conflict, not a replay)", replays, conflicts)
	}
}
