package console

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/relay"
)

// auditLine is one JSON Lines record in the server audit file.
type auditLine struct {
	Kind       string `json:"kind"`
	SessionID  string `json:"session_id,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	State      string `json:"state,omitempty"`
	Text       string `json:"text,omitempty"`
	TextSHA256 string `json:"text_sha256,omitempty"`
	Exit       int    `json:"exit"`
	Event      string `json:"event,omitempty"`
	Reason     string `json:"reason,omitempty"`
	TS         string `json:"ts"`
}

// AuditLog persists command and session audit records as JSON Lines and
// serves them to the console. It implements relay.AuditSink, the store's
// session event callback and the console event sink.
type AuditLog struct {
	mu       sync.Mutex
	file     *os.File
	store    *relay.Store
	commands map[string][]CmdRecord
	sessions map[string]AuditRecord
	now      func() time.Time
}

// SetStore attaches the live store used to merge current session state into
// the audit view. Call it after the store is created.
func (a *AuditLog) SetStore(st *relay.Store) {
	a.mu.Lock()
	a.store = st
	a.mu.Unlock()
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
		commands: make(map[string][]CmdRecord),
		sessions: make(map[string]AuditRecord),
		now:      time.Now,
	}
	if err := a.load(path); err != nil {
		f.Close()
		return nil, err
	}
	return a, nil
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
		a.apply(line)
	}
	return scanner.Err()
}

func (a *AuditLog) apply(line auditLine) {
	switch line.Kind {
	case "command":
		a.commands[line.SessionID] = append(a.commands[line.SessionID], CmdRecord{
			SessionID: line.SessionID,
			Text:      line.Text,
			Exit:      line.Exit,
			At:        line.TS,
		})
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
	}
}

func (a *AuditLog) appendLine(line auditLine) {
	line.TS = a.now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(line)
	if err != nil {
		return
	}
	if _, err := a.file.Write(append(raw, '\n')); err != nil {
		return
	}
	a.apply(line)
}

// RecordCommand implements relay.AuditSink for host command reports.
func (a *AuditLog) RecordCommand(sessionID string, payload json.RawMessage) {
	var cmd struct {
		Text       string `json:"text"`
		TextSHA256 string `json:"text_sha256"`
		Exit       int    `json:"exit"`
		TS         string `json:"ts"`
	}
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	line := auditLine{
		Kind:       "command",
		SessionID:  sessionID,
		Text:       cmd.Text,
		TextSHA256: cmd.TextSHA256,
		Exit:       cmd.Exit,
	}
	a.appendLine(line)
}

// RecordConsoleEvent implements the console event sink (login, approve).
func (a *AuditLog) RecordConsoleEvent(event string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.appendLine(auditLine{Kind: "console", Event: event})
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
	if event != "registered" {
		line.Reason = sess.CloseReason
	}
	a.appendLine(line)
}

// Sessions returns persisted session records merged with live store state.
func (a *AuditLog) Sessions() []AuditRecord {
	a.mu.Lock()
	records := make([]AuditRecord, 0, len(a.sessions))
	for _, rec := range a.sessions {
		records = append(records, rec)
	}
	a.mu.Unlock()

	a.mu.Lock()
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

// Commands returns the persisted command history of one session.
func (a *AuditLog) Commands(sessionID string) []CmdRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]CmdRecord(nil), a.commands[sessionID]...)
}

// Close flushes and closes the audit file.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.file.Close()
}

// Ensure the audit log keeps satisfying the console view interface.
var _ AuditReader = (*AuditLog)(nil)
