package console

import (
	"encoding/json"
	"path/filepath"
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
