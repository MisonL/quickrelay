package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// auditLines parses the JSONL file into maps keyed by kind/event for assertions.
func auditLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("unparseable audit line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

// TestAuditFileResultIdentityAnchoredToStart pins review R-3 (P2): a file-result
// frame must not rewrite the transfer's identity. The start record is what the
// user approved and what the in-flight entry keys on; a host (buggy or tampered)
// that reports a different dir/path/target on the result would otherwise put the
// host's version on disk, so reconciliation shows a record for a path nobody
// approved. The sink anchors the persisted result to the start record's
// identity and writes a file-result-conflict marker when they disagree; the
// settled dedup comparison also includes dir/path so a differing result cannot
// pass as a replay of the recorded outcome.
func TestAuditFileResultIdentityAnchoredToStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer audit.Close()

	start := json.RawMessage(`{"kind":"file","phase":"start","id":1,"dir":"push","path":"/approved/file","target":""}`)
	if err := audit.RecordFileStart("s1", start); err != nil {
		t.Fatalf("start: %v", err)
	}

	// The result reports a different remote path than the recorded start.
	wrong := json.RawMessage(`{"kind":"file","phase":"result","id":1,"dir":"push","path":"/host/claimed","target":"","bytes":42,"sha256":"abc","status":"completed"}`)
	if err := audit.RecordFileResult("s1", wrong); err != nil {
		t.Fatalf("mismatched result: %v, want the outcome still recorded", err)
	}

	lines := auditLines(t, path)
	var result map[string]any
	conflicts := 0
	for _, m := range lines {
		switch {
		case m["kind"] == "file-result" && m["id"] == float64(1):
			result = m
		case m["kind"] == "console" && m["event"] == "file-result-conflict":
			conflicts++
		}
	}
	if result == nil {
		t.Fatalf("no file-result line written: %+v", lines)
	}
	if result["path"] != "/approved/file" {
		t.Fatalf("result line carries the host-claimed path %v instead of the recorded identity", result["path"])
	}
	if conflicts != 1 {
		t.Fatalf("file-result-conflict markers = %d, want 1 (identity mismatch must be visible to reconciliation)", conflicts)
	}
	if rec := audit.Files("s1"); len(rec) != 1 || rec[0].Path != "/approved/file" || rec[0].Status != "completed" {
		t.Fatalf("in-memory record drifted: %+v", rec)
	}

	// The settled comparison includes dir/path: a result for the same id under
	// a different path is a conflict, not a silent replay of the outcome.
	again := json.RawMessage(`{"kind":"file","phase":"result","id":1,"dir":"push","path":"/another/path","target":"","bytes":42,"sha256":"abc","status":"completed"}`)
	if err := audit.RecordFileResult("s1", again); err == nil {
		t.Fatal("settled result with a different path was accepted as replay")
	}
	if n := countConflicts(auditLines(t, path)); n != 2 {
		t.Fatalf("file-result-conflict markers = %d, want 2", n)
	}
}

// TestAuditFileResultIdentityMatchStaysQuiet guards the fix's scope: an honest
// host whose result repeats the start's identity settles with no conflict
// marker, and its replay is deduped as file-result-replay.
func TestAuditFileResultIdentityMatchStaysQuiet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer audit.Close()

	start := json.RawMessage(`{"kind":"file","phase":"start","id":1,"dir":"push","path":"/approved/file","target":""}`)
	if err := audit.RecordFileStart("s1", start); err != nil {
		t.Fatalf("start: %v", err)
	}
	good := json.RawMessage(`{"kind":"file","phase":"result","id":1,"dir":"push","path":"/approved/file","target":"","bytes":42,"sha256":"abc","status":"completed"}`)
	if err := audit.RecordFileResult("s1", good); err != nil {
		t.Fatalf("honest result: %v", err)
	}
	if err := audit.RecordFileResult("s1", good); err != nil {
		t.Fatalf("replay of settled result: %v, want ack", err)
	}
	lines := auditLines(t, path)
	if n := countConflicts(lines); n != 0 {
		t.Fatalf("honest flow wrote %d conflict markers, want 0", n)
	}
	replays := 0
	results := 0
	for _, m := range lines {
		if m["kind"] == "console" && m["event"] == "file-result-replay" {
			replays++
		}
		if m["kind"] == "file-result" {
			results++
		}
	}
	if replays != 1 || results != 1 {
		t.Fatalf("replay markers=%d result lines=%d, want 1 and 1", replays, results)
	}
}

func countConflicts(lines []map[string]any) int {
	n := 0
	for _, m := range lines {
		if m["kind"] == "console" && m["event"] == "file-result-conflict" {
			n++
		}
	}
	return n
}
