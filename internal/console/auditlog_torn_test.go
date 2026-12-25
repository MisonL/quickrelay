package console

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditLogTornTailSelfHeals pins the item 225/7 loader half: a torn,
// unterminated tail (what an unrolled short write leaves) must be truncated
// back to the last complete line, reported in the server log, and never merge
// the next appended record into itself. The old loader skipped the fragment as
// a bad line but kept the bytes, so the next append concatenated onto it and a
// later reload lost the merged record too - one torn write silently swallowed
// the record that followed it.
func TestAuditLogTornTailSelfHeals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	complete := `{"kind":"command-start","session_id":"s1","id":1,"text":"echo healed","ts":"2026-01-01T00:00:00Z"}` + "\n"
	torn := `{"kind":"command-result","session_id":"s1","id":1,"status":"completed","exit":0`
	if err := os.WriteFile(path, []byte(complete+torn), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	prev := log.Default().Writer()
	var logged bytes.Buffer
	log.SetOutput(&logged)
	audit, err := OpenAuditLog(path, nil)
	log.SetOutput(prev)
	if err != nil {
		t.Fatalf("OpenAuditLog: %v", err)
	}

	if !strings.Contains(logged.String(), "torn") {
		t.Fatalf("the truncation was not reported in the server log: %q", logged.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after heal: %v", err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("the file still ends mid-fragment: %q", raw[max(0, len(raw)-8):])
	}
	if strings.Contains(string(raw), "exit") {
		t.Fatalf("the torn fragment survived the heal: %s", raw)
	}

	// The healed log must accept NEW records on their own lines: the torn
	// fragment must not merge the next append into itself. (The pre-heal
	// running record id 1 is settled by the restart sweep as unknown - that is
	// the open-time contract, unrelated to the heal.)
	if err := audit.RecordCommandStart("s1", startPayload(t, 2, "echo after")); err != nil {
		t.Fatalf("start after the heal: %v", err)
	}
	if err := audit.RecordCommandResult("s1", resultPayload(t, 2, 0)); err != nil {
		t.Fatalf("result after the heal: %v", err)
	}
	audit.Close()

	audit2, err := OpenAuditLog(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer audit2.Close()
	cmds := audit2.Commands("s1")
	if len(cmds) != 2 {
		t.Fatalf("records after reload: %+v, want 2", cmds)
	}
	if cmds[0].ID != 1 || cmds[0].Text != "echo healed" || cmds[0].Status != "unknown" {
		t.Fatalf("the pre-heal record must be kept and settled by the restart sweep: %+v", cmds[0])
	}
	if cmds[1].ID != 2 || cmds[1].Text != "echo after" || cmds[1].Status != "completed" || cmds[1].Exit != 0 {
		t.Fatalf("the record after the heal did not survive intact: %+v", cmds[1])
	}
	raw2, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read final: %v", err)
	}
	bad := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw2), "\n"), "\n") {
		var probe map[string]any
		if json.Unmarshal([]byte(line), &probe) != nil {
			bad++
		}
	}
	if bad != 0 {
		t.Fatalf("%d bad lines after the heal-and-append cycle:\n%s", bad, raw2)
	}
}
