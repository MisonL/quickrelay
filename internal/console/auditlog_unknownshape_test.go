package console

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// TestAuditFileResultUnknownNeverCarriesBytesOrSHA pins review R-4 (P2): the
// status whitelist only cleared bytes/sha256/sha256_skipped in the illegal-value
// branch, so a legitimate status:"unknown" frame could still land a checksum and
// a byte count in the record. "Unknown" means the outcome was never verified -
// bytes and sha256 describe content nobody confirmed - and every producer of
// settled unknowns (close sweep, late-ack settle, interrupted transfer) writes
// the bare shape. The sink must normalize that shape at the write entry for
// every unknown, host-reported or not.
func TestAuditFileResultUnknownNeverCarriesBytesOrSHA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer audit.Close()

	start := json.RawMessage(`{"kind":"file","phase":"start","id":1,"dir":"push","path":"/f"}`)
	if err := audit.RecordFileStart("s1", start); err != nil {
		t.Fatalf("start: %v", err)
	}

	// An honest shape violation: unknown that still carries bytes and a
	// checksum. The reason must survive (only the whitelist branch replaces
	// it); the verification fields must not.
	frame := json.RawMessage(`{"kind":"file","phase":"result","id":1,"dir":"push","path":"/f","bytes":9,"sha256":"cafe","sha256_skipped":"超过 256 MiB","status":"unknown","reason":"传输被中断"}`)
	if err := audit.RecordFileResult("s1", frame); err != nil {
		t.Fatalf("unknown result: %v", err)
	}

	var result map[string]any
	for _, m := range auditLines(t, path) {
		if m["kind"] == "file-result" {
			result = m
		}
	}
	if result == nil {
		t.Fatalf("no file-result line written")
	}
	if v, ok := result["sha256"]; ok && v != "" {
		t.Fatalf("unknown result persisted sha256=%v", v)
	}
	if v, ok := result["sha256_skipped"]; ok && v != "" {
		t.Fatalf("unknown result persisted sha256_skipped=%v", v)
	}
	if v, ok := result["bytes"]; ok && v != float64(0) && v != nil {
		t.Fatalf("unknown result persisted bytes=%v", v)
	}
	if result["reason"] != "传输被中断" {
		t.Fatalf("unknown result replaced the host reason: %v", result["reason"])
	}

	// Shape normalization keeps dedup consistent: the same frame replayed must
	// ack as a replay against the normalized record, not conflict with values
	// the normalization discarded.
	if err := audit.RecordFileResult("s1", frame); err != nil {
		t.Fatalf("replayed unknown frame: %v, want idempotent ack", err)
	}

	rec := audit.Files("s1")
	if len(rec) != 1 {
		t.Fatalf("records = %d, want 1", len(rec))
	}
	if rec[0].SHA256 != "" || rec[0].SHA256Skipped != "" || rec[0].BytesSet {
		t.Fatalf("settled unknown kept verification fields: %+v", rec[0])
	}
	if rec[0].Status != "unknown" || rec[0].Reason != "传输被中断" {
		t.Fatalf("settled unknown changed status/reason: %+v", rec[0])
	}
}
