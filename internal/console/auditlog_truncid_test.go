package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MisonL/quickrelay/internal/proto"
)

// hostTruncatedCommandMarker duplicates internal/host's truncation marker so the
// test can craft a start whose text was cut by the host. The fix references the
// shared proto.AuditTruncatedCommandMarker; the value is asserted to match in
// TestAuditTruncatedMarkerIsShared so this literal cannot drift from it.
const hostTruncatedCommandMarker = "\n…（命令过长，已截断；完整内容见 text_sha256）"

func startPayloadSHA(t *testing.T, id uint64, text, sha string) json.RawMessage {
	t.Helper()
	m := map[string]any{"id": id, "text": text}
	if sha != "" {
		m["text_sha256"] = sha
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

// TestAuditTruncatedMarkerIsShared keeps the test's crafted marker pinned to the
// protocol constant the sink and the host both use, so the guard cannot be
// satisfied by a stale literal.
func TestAuditTruncatedMarkerIsShared(t *testing.T) {
	if proto.AuditTruncatedCommandMarker != hostTruncatedCommandMarker {
		t.Fatalf("test marker drifted from proto.AuditTruncatedCommandMarker: %q vs %q",
			hostTruncatedCommandMarker, proto.AuditTruncatedCommandMarker)
	}
}

// TestAuditCommandStartTruncatedIdentityIsNotIdempotent pins review R-2 (P2):
// command-start identity degrades to text-only when text_sha256 is absent, and
// a truncated text is only a shared prefix, not the full command. Two genuinely
// different long commands cut to the same prefix then look byte-identical, and
// the current fingerprint comparison treats the second as an idempotent retry
// and acks it - silently swallowing a distinct request under one audit record.
// When the sha is missing AND the text carries the truncation marker, identity
// is unprovable, so the repeated start must be refused as a conflict instead of
// acked idempotently.
func TestAuditCommandStartTruncatedIdentityIsNotIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer audit.Close()

	// A recorded (unsettled) start whose text is a truncated prefix with no
	// sha: exactly the shape a buggy or tampered host would emit.
	truncated := "rm -rf /var/lib/very/long/path/prefix" + hostTruncatedCommandMarker
	if err := audit.RecordCommandStart("s1", startPayloadSHA(t, 1, truncated, "")); err != nil {
		t.Fatalf("first start: %v", err)
	}

	// A second start with the identical truncated prefix and no sha. It cannot
	// be proven to be the same full command, so it must NOT be acked as an
	// idempotent retry.
	if err := audit.RecordCommandStart("s1", startPayloadSHA(t, 1, truncated, "")); err == nil {
		t.Fatal("a truncated-identity start was acked idempotently; identity is unprovable without a sha")
	}

	// The refusal leaves the original in-flight record intact and marks a
	// conflict.
	if cmds := audit.Commands("s1"); len(cmds) != 1 || cmds[0].Text != truncated {
		t.Fatalf("the refused start disturbed the recorded request: %+v", cmds)
	}
	rawB, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	raw := string(rawB)
	if n := strings.Count(raw, `"kind":"command-start"`); n != 1 {
		t.Fatalf("command-start lines = %d, want 1", n)
	}
	if n := strings.Count(raw, `"event":"command-start-conflict"`); n != 1 {
		t.Fatalf("command-start-conflict lines = %d, want 1", n)
	}
}

// TestAuditCommandStartTruncatedIdentityWithSHAisIdempotent shows the guard is
// narrow: with a real sha present, a truncated text still proves identity, so a
// genuine lost-ack retry of the same full command stays idempotent. Only the
// unprovable (no sha + truncated) shape is refused.
func TestAuditCommandStartTruncatedIdentityWithSHAisIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer audit.Close()

	truncated := "rm -rf /var/lib/very/long/path/prefix" + hostTruncatedCommandMarker
	sha := "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	if err := audit.RecordCommandStart("s1", startPayloadSHA(t, 1, truncated, sha)); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := audit.RecordCommandStart("s1", startPayloadSHA(t, 1, truncated, sha)); err != nil {
		t.Fatalf("same-sha truncated replay: %v, want idempotent ack", err)
	}
	rawB, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	raw := string(rawB)
	if n := strings.Count(raw, `"kind":"command-start"`); n != 1 {
		t.Fatalf("command-start lines = %d, want 1", n)
	}
	if n := strings.Count(raw, `"event":"command-start-conflict"`); n != 0 {
		t.Fatalf("conflict lines = %d, want 0 (a sha-backed replay is not a conflict)", n)
	}
}
