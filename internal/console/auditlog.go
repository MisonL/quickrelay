package console

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

// auditLine is one JSON Lines record in the server audit file. The kinds are
// "session", "console", "command-start", "command-result", "file-start" and
// "file-result". File records carry the direction and remote path on start,
// and bytes/sha256/status on result.
type auditLine struct {
	Kind          string `json:"kind"`
	SessionID     string `json:"session_id,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	State         string `json:"state,omitempty"`
	Event         string `json:"event,omitempty"`
	Reason        string `json:"reason,omitempty"`
	ID            uint64 `json:"id,omitempty"`
	Dir           string `json:"dir,omitempty"`
	Path          string `json:"path,omitempty"`
	Target        string `json:"target,omitempty"`
	Text          string `json:"text,omitempty"`
	TextSHA256    string `json:"text_sha256,omitempty"`
	Exit          *int   `json:"exit,omitempty"`
	Bytes         *int64 `json:"bytes,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SHA256Skipped string `json:"sha256_skipped,omitempty"`
	Status        string `json:"status,omitempty"`
	TS            string `json:"ts"`
}

// startFingerprint is the request identity of one command start: the design
// binds audit identity to the request content, so a repeated start is either
// an idempotent retry (same fingerprint) or a conflict (different content).
type startFingerprint struct {
	text string
	sha  string
}

// AuditLog persists session events, console operations and two-phase command
// records as JSON Lines with fsync-before-ack semantics. It implements
// relay.AuditSink, the store's session event callback and the console event
// sink.
type AuditLog struct {
	// mu guards the in-memory tables and the unavailable flag. It is never
	// held across a file write or an fsync, so a slow disk stalls neither the
	// console pages nor another session's records.
	mu sync.Mutex
	// writeMu is the single writer: it serializes appends so records of two
	// sessions never interleave bytes in the file. The fsync that follows a
	// write runs after writeMu is released.
	writeMu sync.Mutex
	// sessionLocks holds one ordering lock per session with a record in flight,
	// guarded by mu and reference counted by its waiters. A whole record path
	// for one session (duplicate check, append, fsync, apply) runs under its
	// session lock: that keeps the replay and conflict checks from racing and
	// each session's lines in call order, while different sessions are not
	// serialized against each other's fsync.
	sessionLocks map[string]*sessionGate
	file         *os.File
	// path is the audit file the append handle was opened on. Roll-backs and
	// heals truncate through the path: os.Truncate opens a plain write handle,
	// while a handle opened with O_APPEND cannot SetEndOfFile on Windows
	// (ERROR_ACCESS_DENIED, CI-observed). Guarded by writeMu.
	path string
	// goodEnd is the file size up to the last complete (newline-terminated)
	// record. It advances only after a write is proven whole, and a short or
	// failed write rolls the file back to it, so a torn fragment can never
	// merge the next record into itself (item 225/7). Guarded by writeMu,
	// which serializes every append.
	goodEnd int64
	// boundaryUntrusted is the sticky state entered when the roll-back after a
	// short write fails. goodEnd no longer describes where the last complete
	// record ends, so any later append risks merging into a torn tail and
	// confirmed records could even be truncated away on the next roll-back.
	// While set, every append is refused; only the next start load, which
	// re-scans the file and heals its tail, re-establishes a trustworthy
	// boundary by returning a fresh AuditLog (item 225/7 follow-up, R-1).
	// Guarded by writeMu.
	boundaryUntrusted bool
	// shortWriteHook replaces the record write when set. Only tests set it, to
	// inject the torn (short) write an ENOSPC or flaky device would produce.
	shortWriteHook func(raw []byte) (int, error)
	store          *relay.Store
	now            func() time.Time
	commands       map[string]map[uint64]*CmdRecord
	order          map[string][]uint64
	starts         map[string]map[uint64]startFingerprint
	results        map[string]map[uint64]commandOutcome
	transfers      map[string]map[uint64]*FileRecord
	fileOrder      map[string][]uint64
	sessions       map[string]AuditRecord
	// closedAt feeds the retention sweep; the store's janitor calls Reclaim.
	closedAt  map[string]time.Time
	retention time.Duration
	logger    *log.Logger
	// unavailable is set when the last append failed and cleared by the next
	// successful one, so the console and logs can show a broken trail.
	unavailable bool
	// fsyncHook replaces the file fsync when set. Only tests set it, to hold a
	// record's flush in flight and simulate a slow disk.
	fsyncHook func()
}

// sessionGate is one session's audit ordering lock. waiters counts the
// goroutines holding or queueing on mu, guarded by AuditLog.mu, so the map
// entry can be dropped once the session has no record in flight.
type sessionGate struct {
	mu      sync.Mutex
	waiters int
}

// lockSession takes the ordering lock of one session. AuditLog.mu is released
// before blocking on the gate, and is never held while waiting.
func (a *AuditLog) lockSession(sessionID string) *sessionGate {
	a.mu.Lock()
	g := a.sessionLocks[sessionID]
	if g == nil {
		g = &sessionGate{}
		a.sessionLocks[sessionID] = g
	}
	g.waiters++
	a.mu.Unlock()
	g.mu.Lock()
	return g
}

// unlockSession releases a gate taken by lockSession and drops the map entry
// once no goroutine holds or waits for it. Deleting only at zero waiters keeps
// the gate identity stable while any record of that session is in flight.
func (a *AuditLog) unlockSession(sessionID string, g *sessionGate) {
	g.mu.Unlock()
	a.mu.Lock()
	g.waiters--
	if g.waiters == 0 && a.sessionLocks[sessionID] == g {
		delete(a.sessionLocks, sessionID)
	}
	a.mu.Unlock()
}

// OpenAuditLog opens (or creates) path, loads existing records and returns a
// live audit log. The caller owns Close.
func OpenAuditLog(path string, st *relay.Store) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, msg.ConsoleOpenAuditFailed(err)
	}
	a := &AuditLog{
		file:         f,
		path:         path,
		store:        st,
		now:          time.Now,
		sessionLocks: make(map[string]*sessionGate),
		commands:     make(map[string]map[uint64]*CmdRecord),
		order:        make(map[string][]uint64),
		starts:       make(map[string]map[uint64]startFingerprint),
		results:      make(map[string]map[uint64]commandOutcome),
		transfers:    make(map[string]map[uint64]*FileRecord),
		fileOrder:    make(map[string][]uint64),
		sessions:     make(map[string]AuditRecord),
		closedAt:     make(map[string]time.Time),
		retention:    relay.DefaultClosedRetention,
		logger:       log.Default(),
	}
	if st != nil {
		a.retention = st.ClosedRetention()
	}
	if err := a.load(path); err != nil {
		f.Close()
		return nil, err
	}
	a.settleRunning(restartReason)
	return a, nil
}

// restartReason is recorded on records and sessions a previous relay process
// left unsettled (crash, kill, or a shutdown that could not finish its own
// sweep).
const restartReason = "relay-restart"

// settleRunning closes the books on records a previous process left running:
// every unfinished command/file record gets an unknown result and every
// session that never saw a close event is marked closed. It runs once, right
// after load, so the audit trail never contains a running record that no
// future process can finish. A start line whose fsync failed in the previous
// process is covered too: the line is in the file, load reads it, and the
// settlement appends its unknown result.
func (a *AuditLog) settleRunning(reason string) {
	// The records to settle are collected first, then written one by one: the
	// append path takes the per-session lock and the file lock, so it must not
	// run under the table lock.
	a.mu.Lock()
	var lines []auditLine
	for sessionID, ids := range a.order {
		for _, id := range ids {
			rec := a.commands[sessionID][id]
			if rec == nil || rec.Status != "running" {
				continue
			}
			if _, done := a.results[sessionID][id]; done {
				continue
			}
			lines = append(lines, auditLine{
				Kind:      "command-result",
				SessionID: sessionID,
				ID:        id,
				Status:    "unknown",
				Reason:    reason,
			})
		}
	}
	for sessionID, ids := range a.fileOrder {
		for _, id := range ids {
			rec := a.transfers[sessionID][id]
			if rec == nil || rec.Status != "running" {
				continue
			}
			line := auditLine{
				Kind:      "file-result",
				SessionID: sessionID,
				ID:        id,
				Status:    "unknown",
				Reason:    reason,
			}
			line.Dir, line.Path, line.Target = rec.Dir, rec.Path, rec.Target
			lines = append(lines, line)
		}
	}
	for sessionID, rec := range a.sessions {
		if rec.State == relay.StateClosed {
			continue
		}
		lines = append(lines, auditLine{
			Kind:      "session",
			SessionID: sessionID,
			Hostname:  rec.Hostname,
			State:     string(relay.StateClosed),
			Event:     "closed",
			Reason:    reason,
		})
	}
	a.mu.Unlock()

	var failures int
	for _, line := range lines {
		g := a.lockSession(line.SessionID)
		err := a.appendLine(line, true)
		a.unlockSession(line.SessionID, g)
		if err != nil {
			failures++
		}
	}
	if failures > 0 {
		a.logger.Printf("console: audit restart settlement left %d records unwritten", failures)
	}
}

// SetStore attaches the live store used to merge current session state into
// the audit view.
func (a *AuditLog) SetStore(st *relay.Store) {
	a.mu.Lock()
	a.store = st
	if st != nil {
		// Keep the audit memory reclamation window aligned with the store's
		// configurable closed-session retention.
		a.retention = st.ClosedRetention()
	}
	a.mu.Unlock()
}

// maxAuditLineBytes bounds one audit record read at load time. A line longer
// than this is skipped (and logged) instead of failing the whole load: one
// oversized or damaged line in the append-only file must not keep the rest of
// the trail from opening. The writer never emits such a line (command text and
// reasons are capped well below this).
const maxAuditLineBytes = 4 << 20

// readAuditLine reads one newline-terminated line from r, keeping at most max
// bytes. An over-long line is drained to its newline (so the next record
// starts at the right boundary) and reported as overlong with a nil line.
func readAuditLine(r *bufio.Reader, max int) (line []byte, overlong bool, err error) {
	var buf []byte
	for {
		frag, fragErr := r.ReadSlice('\n')
		if len(buf)+len(frag) > max {
			for fragErr == bufio.ErrBufferFull {
				_, fragErr = r.ReadSlice('\n')
			}
			return nil, true, fragErr
		}
		buf = append(buf, frag...)
		if fragErr == bufio.ErrBufferFull {
			continue
		}
		return buf, false, fragErr
	}
}

func (a *AuditLog) load(path string) error {
	rf, err := os.Open(path)
	if err != nil {
		return msg.ConsoleReadAuditFailed(err)
	}
	defer rf.Close()
	reader := bufio.NewReaderSize(rf, 64*1024)
	var last []byte // unterminated final segment, held back until the heal decides
	var lastParses bool
	for {
		line, overlong, err := readAuditLine(reader, maxAuditLineBytes)
		if overlong {
			a.logger.Printf("console: audit log line over %d bytes skipped", maxAuditLineBytes)
		} else if len(line) > 0 {
			if line[len(line)-1] == '\n' {
				var parsed auditLine
				if jsonErr := json.Unmarshal(line, &parsed); jsonErr == nil {
					a.apply(parsed)
				}
			} else {
				// An unterminated final segment is either a complete record
				// that lost its newline or a torn fragment. Neither is applied
				// until healTail restores the end-of-file boundary, so a torn
				// fragment cannot reach the in-memory view it would later
				// merge with on the next append.
				last = append([]byte(nil), line...)
				var parsed auditLine
				lastParses = json.Unmarshal(line, &parsed) == nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return a.healTail(path, last, lastParses)
			}
			return err
		}
	}
}

// healTail restores the append invariant at open time: audit.jsonl must end on
// a complete (newline-terminated) line. A final record that parses but lost
// only its newline is terminated in place and kept - a complete JSON object
// cannot be a strict prefix of the writer's line, so nothing after it was a
// record byte. Anything else past the last newline is a torn fragment from a
// short write or a crash mid-append: it was never acknowledged, so it is
// truncated back to the last complete line and the server log records the heal
// (item 225/7). goodEnd then marks the exact append boundary the writer trusts.
func (a *AuditLog) healTail(path string, last []byte, lastParses bool) error {
	rf, err := os.Open(path)
	if err != nil {
		return err
	}
	defer rf.Close()
	st, err := rf.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	good := size
	const window = 8 << 10
	buf := make([]byte, window)
scan:
	for good > 0 {
		start := max(int64(0), good-int64(len(buf)))
		if _, rerr := rf.ReadAt(buf[:good-start], start); rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}
		for i := good - start - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				good = start + int64(i) + 1
				break scan
			}
		}
		good = start
	}
	if good == size {
		a.goodEnd = size
		return nil
	}
	if lastParses && int64(len(last)) == size-good {
		if _, werr := a.file.Write([]byte("\n")); werr != nil {
			return werr
		}
		a.goodEnd = size + 1
		a.logger.Printf("console: audit log's last record lacked its newline; terminated it in place")
		var parsed auditLine
		if json.Unmarshal(last, &parsed) == nil {
			a.apply(parsed)
		}
		return nil
	}
	if terr := a.truncateFile(good); terr != nil {
		a.logger.Printf("console: audit log tail heal truncate to %d bytes failed: %v", good, terr)
		return terr
	}
	a.goodEnd = good
	a.logger.Printf("console: audit log ends with a torn unterminated record; truncated %d bytes back to the last complete line", size-good)
	return nil
}

func (a *AuditLog) apply(line auditLine) {
	switch line.Kind {
	case "command-start":
		if a.starts[line.SessionID] == nil {
			a.starts[line.SessionID] = make(map[uint64]startFingerprint)
			a.commands[line.SessionID] = make(map[uint64]*CmdRecord)
			a.order[line.SessionID] = nil
		}
		if _, seen := a.starts[line.SessionID][line.ID]; seen {
			return
		}
		a.starts[line.SessionID][line.ID] = startFingerprint{text: line.Text, sha: line.TextSHA256}
		rec := &CmdRecord{SessionID: line.SessionID, ID: line.ID, Text: line.Text, Status: "running", At: line.TS}
		a.commands[line.SessionID][line.ID] = rec
		a.order[line.SessionID] = append(a.order[line.SessionID], line.ID)
	case "command-result":
		if a.results[line.SessionID] == nil {
			a.results[line.SessionID] = make(map[uint64]commandOutcome)
		}
		if _, seen := a.results[line.SessionID][line.ID]; seen {
			return
		}
		// Older logs omitted exit when it was 0; a completed result without
		// the field still means exit 0. Unknown results carry no exit.
		outcome := commandOutcome{status: line.Status, reason: line.Reason}
		if outcome.status == "" {
			outcome.status = "completed"
		}
		if line.Exit != nil {
			outcome.exit = *line.Exit
		}
		a.results[line.SessionID][line.ID] = outcome
		rec := a.commands[line.SessionID][line.ID]
		if rec == nil {
			rec = &CmdRecord{SessionID: line.SessionID, ID: line.ID, At: line.TS}
			if a.commands[line.SessionID] == nil {
				a.commands[line.SessionID] = make(map[uint64]*CmdRecord)
			}
			a.commands[line.SessionID][line.ID] = rec
			a.order[line.SessionID] = append(a.order[line.SessionID], line.ID)
		}
		if line.Exit != nil {
			rec.Exit = *line.Exit
		}
		rec.Status = outcome.status
		rec.Reason = line.Reason
	case "file-start":
		if a.transfers[line.SessionID] == nil {
			a.transfers[line.SessionID] = make(map[uint64]*FileRecord)
			a.fileOrder[line.SessionID] = nil
		}
		if _, seen := a.transfers[line.SessionID][line.ID]; seen {
			return
		}
		rec := &FileRecord{
			SessionID: line.SessionID,
			ID:        line.ID,
			Dir:       line.Dir,
			Path:      line.Path,
			Target:    line.Target,
			Status:    "running",
			At:        line.TS,
		}
		a.transfers[line.SessionID][line.ID] = rec
		a.fileOrder[line.SessionID] = append(a.fileOrder[line.SessionID], line.ID)
	case "file-result":
		if a.transfers[line.SessionID] == nil {
			a.transfers[line.SessionID] = make(map[uint64]*FileRecord)
		}
		rec := a.transfers[line.SessionID][line.ID]
		if rec == nil {
			// A result line can be loaded before its start (for example after
			// an out-of-order merge); keep the direction and path it carries so
			// the record stays reconcilable on its own.
			rec = &FileRecord{SessionID: line.SessionID, ID: line.ID, Dir: line.Dir, Path: line.Path, Target: line.Target, At: line.TS}
			a.transfers[line.SessionID][line.ID] = rec
			a.fileOrder[line.SessionID] = append(a.fileOrder[line.SessionID], line.ID)
		}
		if line.Bytes != nil {
			rec.Bytes = *line.Bytes
			rec.BytesSet = true
		}
		if line.Target != "" {
			rec.Target = line.Target
		}
		rec.SHA256 = line.SHA256
		rec.SHA256Skipped = line.SHA256Skipped
		rec.Status = line.Status
		rec.Reason = line.Reason
		if rec.Status == "" {
			rec.Status = "completed"
		}
	case "session":
		rec := a.sessions[line.SessionID]
		rec.SessionID = line.SessionID
		// The hostname load path repeats the relay's ingress cleanup: a record
		// written by an older relay (before the cleanup existed, or by any
		// other writer of the file) must not put format characters such as a
		// bidi override on the audit page.
		rec.Hostname = relay.SanitizeDisplayText(line.Hostname)
		rec.State = relay.SessionState(line.State)
		if rec.CreatedAt == "" {
			rec.CreatedAt = line.TS
		}
		if line.Reason != "" {
			rec.ClosedAt = line.TS
			rec.CloseReason = line.Reason
			if at, err := time.Parse(time.RFC3339, line.TS); err == nil {
				a.closedAt[line.SessionID] = at
			}
		}
		a.sessions[line.SessionID] = rec
	case "console":
		// Console operation records are appended for audit only.
	}
}

// appendLine writes and (optionally) fsyncs one record before updating the
// in-memory view. The caller holds the record's session lock (or runs at open
// time, before the log is published), so lines of one session reach the file
// in call order. The single-writer lock covers the write only: the fsync runs
// after it is released, so a slow disk holds up only the session whose record
// is being flushed.
func (a *AuditLog) appendLine(line auditLine, sync bool) error {
	line.TS = a.now().UTC().Format(time.RFC3339)
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if err := a.appendToFile(append(raw, '\n'), sync); err != nil {
		a.setUnavailable(true)
		return err
	}
	a.setUnavailable(false)
	a.mu.Lock()
	a.apply(line)
	a.mu.Unlock()
	return nil
}

// appendToFile is the single writer: the write runs under writeMu so no two
// lines can interleave, and the fsync runs after writeMu is released. The
// write must land whole: a short write (ENOSPC or a device error returning
// n < len(raw)) leaves a torn fragment whose newline is missing, and the next
// record would merge onto it - one torn write then loses the record that
// follows it. Any mismatch rolls the file back to goodEnd (the last complete
// line's end, maintained under writeMu) before the error is reported, so the
// append boundary stays whole for the next writer (item 225/7). A roll-back
// that itself fails leaves the boundary unproven: the sink then enters the
// sticky boundaryUntrusted state and refuses every later append, because
// appending past an unknown torn tail would merge records and a follow-up
// roll-back could truncate confirmed ones. Only the next start load re-scan
// restores a trustworthy boundary.
func (a *AuditLog) appendToFile(raw []byte, sync bool) error {
	a.writeMu.Lock()
	if a.boundaryUntrusted {
		a.writeMu.Unlock()
		return errBoundaryUntrusted
	}
	n, err := a.writeRecord(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err != nil || n != len(raw) {
		if terr := a.truncateFile(a.goodEnd); terr != nil {
			a.boundaryUntrusted = true
			a.logger.Printf("console: audit log rollback after a short write failed: %v; the append boundary is no longer provable, so this process refuses all further audit writes until restart, when the log is re-scanned and its tail healed", terr)
		}
		a.writeMu.Unlock()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	a.goodEnd += int64(n)
	a.writeMu.Unlock()
	if !sync {
		return nil
	}
	if a.fsyncHook != nil {
		a.fsyncHook()
		return nil
	}
	return a.file.Sync()
}

// errBoundaryUntrusted is returned by every append after a failed roll-back:
// writing past an unproven boundary would merge a record into a torn tail.
// The refusal ends with the process; the next start load heals the tail and
// returns a fresh sink with a rescanned boundary.
var errBoundaryUntrusted = errors.New("console: audit append boundary untrusted after a failed roll-back; writes refused until restart")

// truncateFile sets the audit file's size. Path-based (see the path field) and
// always run under writeMu, so no append is in flight mid-truncate.
func (a *AuditLog) truncateFile(size int64) error {
	return os.Truncate(a.path, size)
}

// writeRecord is the seam through which records reach the file. Production
// writes go straight to the fd; shortWriteHook (tests only) replaces the write
// to inject the torn partial write a full disk would produce.
func (a *AuditLog) writeRecord(raw []byte) (int, error) {
	if a.shortWriteHook != nil {
		return a.shortWriteHook(raw)
	}
	return a.file.Write(raw)
}

func (a *AuditLog) setUnavailable(v bool) {
	a.mu.Lock()
	a.unavailable = v
	a.mu.Unlock()
}

// commandIdentityProvable reports whether a command-start carries enough to
// prove it is the same request as one already recorded under the id. The host
// always sends the full-text text_sha256, so identity is provable whenever that
// sha is present. It is not provable from a text alone once the host truncated
// it: the trailing marker means the recorded text is only a shared prefix, and
// two genuinely different long commands cut to the same prefix would collide. A
// missing sha plus truncated text therefore never backs an idempotent ack; the
// repeated start is refused as a conflict instead of silently merging a distinct
// request into one audit record (review R-2).
func commandIdentityProvable(text, sha string) bool {
	if sha != "" {
		return true
	}
	return !strings.HasSuffix(text, proto.AuditTruncatedCommandMarker)
}

// RecordCommandStart durably appends the start record. A nil return is the
// precondition for the relay's ack; any error leaves the command unexecuted.
// A repeated start for an unsettled id is judged by its request fingerprint
// (text + text_sha256, per the design's content-bound identity): the identical
// request is an idempotent retry - no second record is written and the
// in-flight entry is left intact - while different content is a conflict and
// stays refused. A fingerprint built from truncated text with no text_sha256
// does not prove sameness (commandIdentityProvable, review R-2), so it is
// refused as a conflict rather than acked idempotently. Once the record has
// settled the id's outcome is closed and every new start is refused; the marker
// mirrors the file side (review D-3): the identical request is
// `command-start-replay`, different or unprovable content is
// `command-start-conflict`.
func (a *AuditLog) RecordCommandStart(sessionID string, payload json.RawMessage) error {
	var cmd struct {
		ID         uint64 `json:"id"`
		Text       string `json:"text"`
		TextSHA256 string `json:"text_sha256"`
	}
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return fmt.Errorf("console: malformed command-start payload: %w", err)
	}
	g := a.lockSession(sessionID)
	defer a.unlockSession(sessionID, g)
	a.mu.Lock()
	prev, replayed := a.starts[sessionID][cmd.ID]
	_, settled := a.results[sessionID][cmd.ID]
	a.mu.Unlock()
	if replayed {
		same := prev == (startFingerprint{text: cmd.Text, sha: cmd.TextSHA256}) && commandIdentityProvable(cmd.Text, cmd.TextSHA256)
		if settled {
			// The id's outcome is closed; a new start for it is refused
			// regardless (refusing keeps the settled record authoritative).
			// Content only picks the marker, matching the file side: an
			// identical request is a replay, different content a conflict.
			event, message := "command-start-replay", "replayed after settling"
			if !same {
				event, message = "command-start-conflict", "carries different content than the recorded request"
			}
			if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: event}, false); err != nil {
				return err
			}
			return fmt.Errorf("console: command-start id %d %s", cmd.ID, message)
		}
		if same {
			// Idempotent retry of the same request: acknowledge without
			// writing a second line and without clearing the in-flight entry.
			return nil
		}
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "command-start-conflict"}, false); err != nil {
			return err
		}
		return fmt.Errorf("console: command-start id %d does not provably match the recorded request", cmd.ID)
	}
	return a.appendLine(auditLine{
		Kind:       "command-start",
		SessionID:  sessionID,
		ID:         cmd.ID,
		Text:       cmd.Text,
		TextSHA256: cmd.TextSHA256,
	}, true)
}

// commandOutcome is the recorded result of one command: an exit code for a
// completed command, or status "unknown" with a reason when the host reported
// that the command was interrupted.
type commandOutcome struct {
	exit   int
	status string
	reason string
}

// RecordCommandResult appends the deduplicated result record. A nil return
// is the precondition for the relay's result ack; a persistence failure is
// reported so the host pauses before running the next command. A host may
// report an interrupted command as status "unknown" with a reason and no exit
// code; older hosts only send exit codes.
func (a *AuditLog) RecordCommandResult(sessionID string, payload json.RawMessage) error {
	var cmd struct {
		ID     uint64 `json:"id"`
		Exit   int    `json:"exit"`
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return fmt.Errorf("console: malformed command-result payload: %w", err)
	}
	unknown := cmd.Status == "unknown"
	// The reason is host-reported text. The relay bounds it at the frame
	// boundary, but the sink is the last place before the file, so it applies
	// the same rule again (idempotent for an already-clean reason).
	reason := relay.SanitizeAuditReason(cmd.Reason)
	outcome := commandOutcome{exit: cmd.Exit, status: "completed"}
	if unknown {
		outcome = commandOutcome{status: "unknown", reason: reason}
	}
	g := a.lockSession(sessionID)
	defer a.unlockSession(sessionID, g)
	a.mu.Lock()
	existing, seen := a.results[sessionID][cmd.ID]
	a.mu.Unlock()
	if seen {
		if existing == outcome {
			return a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "command-result-replay"}, false)
		}
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "command-result-conflict"}, false); err != nil {
			return err
		}
		return fmt.Errorf("console: command-result id %d conflicts with the recorded outcome", cmd.ID)
	}
	line := auditLine{
		Kind:      "command-result",
		SessionID: sessionID,
		ID:        cmd.ID,
		Status:    outcome.status,
		Reason:    outcome.reason,
	}
	if !unknown {
		exit := cmd.Exit
		line.Exit = &exit
	}
	return a.appendLine(line, true)
}

// RecordCommandUnknown marks an interrupted command's result as unknown.
func (a *AuditLog) RecordCommandUnknown(sessionID string, commandID uint64) error {
	g := a.lockSession(sessionID)
	defer a.unlockSession(sessionID, g)
	a.mu.Lock()
	_, settled := a.results[sessionID][commandID]
	a.mu.Unlock()
	if settled {
		return nil
	}
	return a.appendLine(auditLine{
		Kind:      "command-result",
		SessionID: sessionID,
		ID:        commandID,
		Status:    "unknown",
	}, true)
}

// RecordFileStart durably appends a file start record (content move or
// destructive file command). The repeated-start rule mirrors
// RecordCommandStart with the file kind's request fields - dir/path/target:
// the identical request while the record is still running is an idempotent
// retry, different content conflicts, and a settled record refuses even the
// identical replay.
func (a *AuditLog) RecordFileStart(sessionID string, payload json.RawMessage) error {
	var rec struct {
		ID     uint64 `json:"id"`
		Dir    string `json:"dir"`
		Path   string `json:"path"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal(payload, &rec); err != nil {
		return fmt.Errorf("console: malformed file-start payload: %w", err)
	}
	g := a.lockSession(sessionID)
	defer a.unlockSession(sessionID, g)
	a.mu.Lock()
	cur := a.transfers[sessionID][rec.ID]
	a.mu.Unlock()
	if cur != nil {
		same := cur.Dir == rec.Dir && cur.Path == rec.Path && cur.Target == rec.Target
		if same && cur.Status == "running" {
			return nil
		}
		event := "file-start-replay"
		message := "replayed"
		if !same {
			event = "file-start-conflict"
			message = "carries different content than the recorded request"
		}
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: event}, false); err != nil {
			return err
		}
		return fmt.Errorf("console: file-start id %d %s", rec.ID, message)
	}
	return a.appendLine(auditLine{
		Kind:      "file-start",
		SessionID: sessionID,
		ID:        rec.ID,
		Dir:       rec.Dir,
		Path:      rec.Path,
		Target:    rec.Target,
	}, true)
}

// invalidFileResultReason is the fixed audit reason recorded when a host
// reports a file result whose status is outside the completed/failed/unknown
// enum: the record is settled as unknown with this reason instead of letting
// an arbitrary host string into the status field of audit.jsonl (the sink is
// the last gate before the file, per the reason-sanitizing rule above). The
// literal is a kind-2 fixed phrase quoted verbatim by docs/audit.md and
// docs/i18n.md.
const invalidFileResultReason = "状态非法，按未知结算"

// RecordFileResult durably appends the deduplicated file result (content move
// or destructive file command).
// An identical replay is idempotent; a different outcome for the same id is
// refused, and the dedup comparison includes the transfer identity (dir/path),
// not just the outcome fields. When a start is recorded, the persisted result
// is anchored to the start record's identity: a frame claiming a different
// dir/path/target is marked file-result-conflict and normalized to the approved
// identity (review R-3). A host-reported status outside the
// completed/failed/unknown whitelist is normalized to unknown with the fixed
// reason first, so dedup and the byte-count rule see only in-enum values.
// Every unknown - whitelisted or normalized - is written without bytes,
// sha256 or sha256_skipped: an unverified outcome has no verified content to
// describe, and the uniform shape keeps replayed frames deduping (review R-4).
func (a *AuditLog) RecordFileResult(sessionID string, payload json.RawMessage) error {
	var rec struct {
		ID            uint64 `json:"id"`
		Dir           string `json:"dir"`
		Path          string `json:"path"`
		Target        string `json:"target"`
		Bytes         int64  `json:"bytes"`
		SHA256        string `json:"sha256"`
		SHA256Skipped string `json:"sha256_skipped"`
		Status        string `json:"status"`
		// Reason is absent from a completed result and from an older host that
		// does not report one, so it must not make the payload malformed.
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(payload, &rec); err != nil {
		return fmt.Errorf("console: malformed file-result payload: %w", err)
	}
	switch rec.Status {
	case "completed", "failed", "unknown":
	default:
		rec.Status = "unknown"
		rec.Reason = invalidFileResultReason
	}
	if rec.Status == "unknown" {
		// The unknown shape is uniform at the write entry, host-reported or
		// normalized: an outcome nobody verified carries no byte count and no
		// checksum (the same shape every settled-unknown producer writes -
		// close sweep, late-ack settle, interrupted transfer), and clearing
		// here keeps replayed frames deduping against the stored record
		// instead of conflicting with values the shape excludes (R-4).
		rec.Bytes = 0
		rec.SHA256 = ""
		rec.SHA256Skipped = ""
	}
	// Same sink-side bound as RecordCommandResult: the reason is host text.
	rec.Reason = relay.SanitizeAuditReason(rec.Reason)
	g := a.lockSession(sessionID)
	defer a.unlockSession(sessionID, g)
	a.mu.Lock()
	cur := a.transfers[sessionID][rec.ID]
	settled := false
	var recorded FileRecord
	if cur != nil && cur.Status != "running" {
		recorded, settled = *cur, true
	}
	a.mu.Unlock()
	if settled {
		if recorded.Dir == rec.Dir && recorded.Path == rec.Path && recorded.Bytes == rec.Bytes && recorded.SHA256 == rec.SHA256 && recorded.SHA256Skipped == rec.SHA256Skipped && recorded.Status == rec.Status && recorded.Target == rec.Target && recorded.Reason == rec.Reason {
			return a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "file-result-replay"}, false)
		}
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "file-result-conflict"}, false); err != nil {
			return err
		}
		return fmt.Errorf("console: file-result id %d conflicts with the recorded outcome", rec.ID)
	}
	// A recorded start is the identity the user approved and what
	// reconciliation matches the result against; a result frame claiming a
	// different dir/path/target must not rewrite it on disk. The persisted
	// line keeps the start record's identity and a file-result-conflict
	// marker exposes the disagreement to reconciliation (review R-3).
	if cur != nil && (cur.Dir != rec.Dir || cur.Path != rec.Path || cur.Target != rec.Target) {
		if err := a.appendLine(auditLine{Kind: "console", SessionID: sessionID, Event: "file-result-conflict"}, false); err != nil {
			return err
		}
		rec.Dir, rec.Path, rec.Target = cur.Dir, cur.Path, cur.Target
	}
	line := auditLine{
		Kind:          "file-result",
		SessionID:     sessionID,
		ID:            rec.ID,
		Dir:           rec.Dir,
		Path:          rec.Path,
		Target:        rec.Target,
		SHA256:        rec.SHA256,
		SHA256Skipped: rec.SHA256Skipped,
		Status:        rec.Status,
		Reason:        rec.Reason,
	}
	// Only content moves carry a byte count; destructive commands do not.
	// An unknown result (interrupted transfer) never carries one either: the
	// transfer did not finish, so a byte count would be a made-up zero. The
	// same symmetry as RecordCommandResult, which drops exit for unknown.
	if transferDir(rec.Dir) && rec.Status != "unknown" {
		line.Bytes = &rec.Bytes
	}
	return a.appendLine(line, true)
}

// RecordFileUnknown marks an interrupted file transfer's result as unknown.
// The direction and remote path are copied from the start record so the
// result line can be reconciled on its own.
func (a *AuditLog) RecordFileUnknown(sessionID string, fileID uint64) error {
	g := a.lockSession(sessionID)
	defer a.unlockSession(sessionID, g)
	a.mu.Lock()
	var existing FileRecord
	haveExisting := false
	if cur := a.transfers[sessionID][fileID]; cur != nil {
		existing, haveExisting = *cur, true
	}
	a.mu.Unlock()
	if haveExisting && existing.Status != "running" {
		return nil
	}
	line := auditLine{
		Kind:      "file-result",
		SessionID: sessionID,
		ID:        fileID,
		Status:    "unknown",
	}
	if haveExisting {
		line.Dir = existing.Dir
		line.Path = existing.Path
		line.Target = existing.Target
	}
	return a.appendLine(line, true)
}

// RecordConsoleEvent implements the console event sink (login, approve,
// reissue and throttling). The line belongs to no session, so it only passes
// through the single-writer lock.
func (a *AuditLog) RecordConsoleEvent(event string) error {
	return a.appendLine(auditLine{Kind: "console", Event: event}, true)
}

// OnSessionEvent persists session lifecycle records; it is wired as the
// store's OnSessionEvent callback.
func (a *AuditLog) OnSessionEvent(sess relay.Session, event string) {
	g := a.lockSession(sess.ID)
	defer a.unlockSession(sess.ID, g)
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

// transferDir reports whether a file record is a content move (which carries a
// byte count) rather than a destructive FileCmd.
func transferDir(dir string) bool {
	return dir == "push" || dir == "pull" || dir == "rw"
}

// Reclaim drops the per-session command and transfer tables once the session
// has been closed for the audit retention window (the same window the store
// uses to drop closed sessions). Session rows go too; the JSONL remains the
// historical record. It is wired to the store janitor, which supplies the
// injected clock.
func (a *AuditLog) Reclaim(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, closed := range a.closedAt {
		if now.Sub(closed) < a.retention {
			continue
		}
		delete(a.commands, id)
		delete(a.order, id)
		delete(a.starts, id)
		delete(a.results, id)
		delete(a.transfers, id)
		delete(a.fileOrder, id)
		delete(a.sessions, id)
		delete(a.closedAt, id)
	}
}

// Sessions returns persisted session records merged with live store state.
// The hostname is run through the relay's display cleanup on the way out as
// well (idempotent), so the audit page cannot receive a format character from
// any record that predates the load-path cleanup.
func (a *AuditLog) Sessions() []AuditRecord {
	a.mu.Lock()
	records := make([]AuditRecord, 0, len(a.sessions))
	for _, rec := range a.sessions {
		rec.Hostname = relay.SanitizeDisplayText(rec.Hostname)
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
				Hostname:  relay.SanitizeDisplayText(sess.Hostname),
				State:     sess.State,
				CreatedAt: sess.CreatedAt.UTC().Format(time.RFC3339),
			}
			if sess.State == relay.StateClosed {
				rec.ClosedAt = sess.ClosedAt.UTC().Format(time.RFC3339)
				rec.CloseReason = sess.CloseReason
			}
			records = append(records, rec)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].CreatedAt < records[j].CreatedAt })
	return records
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

// Files returns the file transfer history of one session in transfer order.
func (a *AuditLog) Files(sessionID string) []FileRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []FileRecord
	for _, id := range a.fileOrder[sessionID] {
		if rec := a.transfers[sessionID][id]; rec != nil {
			out = append(out, *rec)
		}
	}
	return out
}

// Close flushes and closes the audit file. The server drains in-flight
// handlers before calling it, so no record writer is running.
func (a *AuditLog) Close() error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.file.Sync()
	return a.file.Close()
}

var _ AuditReader = (*AuditLog)(nil)
var _ relay.AuditSink = (*AuditLog)(nil)
