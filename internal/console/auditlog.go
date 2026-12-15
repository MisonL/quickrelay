package console

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/relay"
)

// auditLine is one JSON Lines record in the server audit file. The four
// kinds are "session", "console", "command-start" and "command-result".
type auditLine struct {
	Kind       string `json:"kind"`
	SessionID  string `json:"session_id,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	State      string `json:"state,omitempty"`
	Event      string `json:"event,omitempty"`
	Reason     string `json:"reason,omitempty"`
	ID         uint64 `json:"id,omitempty"`
	Text       string `json:"text,omitempty"`
	TextSHA256 string `json:"text_sha256,omitempty"`
	Exit       int    `json:"exit"`
	Status     string `json:"status,omitempty"`
	TS         string `json:"ts"`
}

// AuditLog persists session events, console operations and two-phase command
// records as JSON Lines with fsync-before-ack semantics. It implements
// relay.AuditSink, the store's session event callback and the console event
// sink.
type AuditLog struct {
	mu       sync.Mutex
	file     *os.File
	store    *relay.Store
	now      func() time.Time
	commands map[string]map[uint64]*CmdRecord
	order    map[string][]uint64
	starts   map[string]map[uint64]string
	results  map[string]map[uint64]int
	sessions map[string]AuditRecord
	logger   *log.Logger
	// unavailable is set when the last append failed and cleared by the next
	// successful one, so the console and logs can show a broken trail.
	unavailable bool
}

// OpenAuditLog opens (or creates) path, loads existing records and returns a
// live audit log. The caller owns Close.
func OpenAuditLog(path string, st *relay.Store) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("console: open audit log: %w", err)
	}
	a := &AuditLog{
		file:     f,
		store:    st,
		now:      time.Now,
		commands: make(map[string]map[uint64]*CmdRecord),
		order:    make(map[string][]uint64),
		starts:   make(map[string]map[uint64]string),
		results:  make(map[string]map[uint64]int),
		sessions: make(map[string]AuditRecord),
		logger:   log.Default(),
	}
	if err := a.load(path); err != nil {
		f.Close()
		return nil, err
	}
	return a, nil
}

// SetStore attaches the live store used to merge current session state into
// the audit view.
func (a *AuditLog) SetStore(st *relay.Store) {
	a.mu.Lock()
	a.store = st
	a.mu.Unlock()
}

func (a *AuditLog) load(path string) error {
	rf, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("console: read audit log: %w", err)
	}
	defer rf.Close()
	scanner := bufio.NewScanner(rf)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scanner.Scan() {
		var line auditLine
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			continue
		}
		a.apply(line, true)
	}
	return scanner.Err()
}

func (a *AuditLog) apply(line auditLine, historical bool) {
	switch line.Kind {
	case "command-start":
		if a.starts[line.SessionID] == nil {
			a.starts[line.SessionID] = make(map[uint64]string)
			a.commands[line.SessionID] = make(map[uint64]*CmdRecord)
			a.order[line.SessionID] = nil
		}
		if _, seen := a.starts[line.SessionID][line.ID]; seen {
			return
		}
		a.starts[line.SessionID][line.ID] = commandFingerprint(line.Text, line.TextSHA256)
		rec := &CmdRecord{SessionID: line.SessionID, ID: line.ID, Text: line.Text, Status: "running", At: line.TS}
		a.commands[line.SessionID][line.ID] = rec
		a.order[line.SessionID] = append(a.order[line.SessionID], line.ID)
	case "command-result":
		if a.results[line.SessionID] == nil {
			a.results[line.SessionID] = make(map[uint64]int)
		}
		if _, seen := a.results[line.SessionID][line.ID]; seen {
			return
		}
		a.results[line.SessionID][line.ID] = line.Exit
		rec := a.commands[line.SessionID][line.ID]
		if rec == nil {
			rec = &CmdRecord{SessionID: line.SessionID, ID: line.ID, At: line.TS}
			if a.commands[line.SessionID] == nil {
				a.commands[line.SessionID] = make(map[uint64]*CmdRecord)
			}
			a.commands[line.SessionID][line.ID] = rec
			a.order[line.SessionID] = append(a.order[line.SessionID], line.ID)
		}
		rec.Exit = line.Exit
		rec.Status = line.Status
		if rec.Status == "" {
			rec.Status = "completed"
		}
	case "session":
		rec := a.sessions[line.SessionID]
		rec.SessionID = line.SessionID
		rec.Hostname = line.Hostname
		rec.State = relay.SessionState(line.State)
		if rec.CreatedAt == "" {
			rec.CreatedAt = line.TS
		}
		if line.Reason != "" {
			rec.ClosedAt = line.TS
			rec.CloseReason = line.Reason
		}
		a.sessions[line.SessionID] = rec
	case "console":
		// Console operation records are appended for audit only.
	}
	_ = historical
}

// appendLine writes and (optionally) fsyncs one record before updating the
// in-memory view.
func (a *AuditLog) appendLine(line auditLine, sync bool) error {
	line.TS = a.now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if _, err := a.file.Write(append(raw, '\n')); err != nil {
		a.unavailable = true
		return err
	}
	if sync {
		if err := a.file.Sync(); err != nil {
			a.unavailable = true
			return err
		}
	}
	a.unavailable = false
	a.apply(line, false)
	return nil
}

// RecordCommandStart durably appends the start record. A nil return is the
// precondition for the relay's ack; any error leaves the command unexecuted.
func (a *AuditLog) RecordCommandStart(sessionID string, payload json.RawMessage) error {
	var cmd struct {
		ID         uint64 `json:"id"`
		Text       string `json:"text"`
		TextSHA256 string `json:"text_sha256"`
	}
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return fmt.Errorf("console: malformed command-start payload: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.starts[sessionID][cmd.ID]; ok {
		// The host refuses id reuse before execution; a second start for the
		// same id is a protocol violation, not an idempotent retry.
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "command-start-replay"}, false); err != nil {
			return err
		}
		return fmt.Errorf("console: command-start id %d replayed", cmd.ID)
	}
	return a.appendLine(auditLine{
		Kind:       "command-start",
		SessionID:  sessionID,
		ID:         cmd.ID,
		Text:       cmd.Text,
		TextSHA256: cmd.TextSHA256,
	}, true)
}

// RecordCommandResult appends the deduplicated result record. A nil return
// is the precondition for the relay's result ack; a persistence failure is
// reported so the host pauses before running the next command.
func (a *AuditLog) RecordCommandResult(sessionID string, payload json.RawMessage) error {
	var cmd struct {
		ID   uint64 `json:"id"`
		Exit int    `json:"exit"`
	}
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return fmt.Errorf("console: malformed command-result payload: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if exit, ok := a.results[sessionID][cmd.ID]; ok {
		if exit == cmd.Exit {
			return a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "command-result-replay"}, false)
		}
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "command-result-conflict"}, false); err != nil {
			return err
		}
		return fmt.Errorf("console: command-result id %d conflicts with the recorded exit code", cmd.ID)
	}
	return a.appendLine(auditLine{
		Kind:      "command-result",
		SessionID: sessionID,
		ID:        cmd.ID,
		Exit:      cmd.Exit,
		Status:    "completed",
	}, true)
}

// RecordCommandUnknown marks an interrupted command's result as unknown.
func (a *AuditLog) RecordCommandUnknown(sessionID string, commandID uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.results[sessionID][commandID]; ok {
		return nil
	}
	return a.appendLine(auditLine{
		Kind:      "command-result",
		SessionID: sessionID,
		ID:        commandID,
		Status:    "unknown",
	}, true)
}

// RecordConsoleEvent implements the console event sink (login, approve,
// reissue and throttling).
func (a *AuditLog) RecordConsoleEvent(event string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.appendLine(auditLine{Kind: "console", Event: event}, true)
}

// OnSessionEvent persists session lifecycle records; it is wired as the
// store's OnSessionEvent callback.
func (a *AuditLog) OnSessionEvent(sess relay.Session, event string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	line := auditLine{
		Kind:      "session",
		SessionID: sess.ID,
		Hostname:  sess.Hostname,
		State:     string(sess.State),
		Event:     event,
	}
	if event == "closed" {
		line.Reason = sess.CloseReason
	}
	if err := a.appendLine(line, true); err != nil {
		a.logger.Printf("console: audit session event failed session=%s event=%s: %v", relay.Fingerprint(sess.ID), event, err)
	}
}

// AuditUnavailable reports whether the most recent append failed. The audit
// view surfaces this as a warning instead of silently losing records.
func (a *AuditLog) AuditUnavailable() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unavailable
}

// Sessions returns persisted session records merged with live store state.
func (a *AuditLog) Sessions() []AuditRecord {
	a.mu.Lock()
	records := make([]AuditRecord, 0, len(a.sessions))
	for _, rec := range a.sessions {
		records = append(records, rec)
	}
	live := a.store
	a.mu.Unlock()

	if live != nil {
		for _, sess := range live.All() {
			found := false
			for i := range records {
				if records[i].SessionID == sess.ID {
					found = true
					break
				}
			}
			if found {
				continue
			}
			rec := AuditRecord{
				SessionID: sess.ID,
				Hostname:  sess.Hostname,
				State:     sess.State,
				CreatedAt: sess.CreatedAt.Format(time.RFC3339),
			}
			if sess.State == relay.StateClosed {
				rec.ClosedAt = sess.ClosedAt.Format(time.RFC3339)
				rec.CloseReason = sess.CloseReason
			}
			records = append(records, rec)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].CreatedAt < records[j].CreatedAt })
	return records
}

// commandFingerprint binds a start record to the exact command text so a
// replayed id with different content is refused.
func commandFingerprint(text, sha string) string {
	if sha != "" {
		return text + "\x00" + sha
	}
	sum := sha256.Sum256([]byte(text))
	return text + "\x00" + hex.EncodeToString(sum[:])
}

// Commands returns the command history of one session in execution order.
func (a *AuditLog) Commands(sessionID string) []CmdRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []CmdRecord
	for _, id := range a.order[sessionID] {
		if rec := a.commands[sessionID][id]; rec != nil {
			out = append(out, *rec)
		}
	}
	return out
}

// Close flushes and closes the audit file.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.file.Sync()
	return a.file.Close()
}

var _ AuditReader = (*AuditLog)(nil)
var _ relay.AuditSink = (*AuditLog)(nil)
