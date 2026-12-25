package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestAuditLogFileResultStatusWhitelist pins item 225/4: the host-reported
// status of a file result must pass the completed/failed/unknown whitelist at
// the sink. Anything else (garbage, empty, wrong case) is normalized to
// status unknown with the fixed reason before the record is written, so a
// modified host cannot plant arbitrary strings in the status field of
// audit.jsonl; the byte-count rule follows the normalization (unknown never
// carries bytes), and in-whitelist values are recorded verbatim.
func TestAuditLogFileResultStatusWhitelist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}
	defer audit.Close()

	// id1: out-of-enum status.
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 1, "push", "/srv/a")); err != nil {
		t.Fatalf("start 1: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 1, "push", "/srv/a", 10, "aa", "success")); err != nil {
		t.Fatalf("illegal-status result: %v", err)
	}
	// id2: empty status.
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 2, "push", "/srv/b")); err != nil {
		t.Fatalf("start 2: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 2, "push", "/srv/b", 5, "bb", "")); err != nil {
		t.Fatalf("empty-status result: %v", err)
	}
	// id3: wrong case is out of enum too.
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 3, "remove", "/srv/c")); err != nil {
		t.Fatalf("start 3: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 3, "remove", "/srv/c", 0, "", "FAILED")); err != nil {
		t.Fatalf("uppercase-status result: %v", err)
	}
	// In-whitelist values stay verbatim.
	if err := audit.RecordFileStart("s1", fileStartPayload(t, 4, "push", "/srv/d")); err != nil {
		t.Fatalf("start 4: %v", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 4, "push", "/srv/d", 7, "dd", "completed")); err != nil {
		t.Fatalf("completed result: %v", err)
	}

	files := audit.Files("s1")
	byID := map[uint64]FileRecord{}
	for _, f := range files {
		byID[f.ID] = f
	}
	for _, id := range []uint64{1, 2, 3} {
		rec := byID[id]
		if rec.Status != "unknown" || rec.Reason != "状态非法，按未知结算" {
			t.Fatalf("record %d not normalized: %+v", id, rec)
		}
	}
	if rec := byID[4]; rec.Status != "completed" || rec.Bytes != 7 || !rec.BytesSet {
		t.Fatalf("in-whitelist result was altered: %+v", rec)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var normalized, mergedBytes int
	for _, line := range splitLines(string(raw)) {
		var probe struct {
			Kind   string `json:"kind"`
			ID     uint64 `json:"id"`
			Status string `json:"status"`
			Bytes  *int64 `json:"bytes"`
			SHA256 string `json:"sha256"`
		}
		if json.Unmarshal([]byte(line), &probe) != nil {
			continue
		}
		if probe.Kind != "file-result" {
			continue
		}
		if (probe.ID == 1 || probe.ID == 2 || probe.ID == 3) && probe.Status == "unknown" {
			normalized++
			if probe.Bytes != nil {
				mergedBytes++
			}
			if probe.SHA256 != "" {
				t.Fatalf("normalized unknown result still carries sha256: %s", line)
			}
		}
	}
	if normalized != 3 {
		t.Fatalf("normalized file-result lines = %d, want 3\n%s", normalized, raw)
	}
	if mergedBytes != 0 {
		t.Fatalf("a normalized unknown result still carries a byte count")
	}

	// The same illegal frame replayed later dedups against the normalized
	// outcome (idempotent), and a different outcome still conflicts.
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 1, "push", "/srv/a", 10, "aa", "success")); err != nil {
		t.Fatalf("identical illegal replay: %v, want idempotent", err)
	}
	if err := audit.RecordFileResult("s1", fileResultPayload(t, 1, "push", "/srv/a", 10, "aa", "completed")); err == nil {
		t.Fatal("a settled record accepted a different outcome")
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
