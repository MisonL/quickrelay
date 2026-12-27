package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/proto"
)

// Audit record kinds. Command frames use "command"; file transfer frames use
// "file". A frame without a kind is a command (backward compatible).
const (
	auditKindCommand = "command"
	auditKindFile    = "file"
)

// auditFrame is the control-frame payload for the two-phase audit. Commands
// carry text/exit fields; file transfers carry direction, remote path, byte
// count and checksum. Neither carries file content or an agent-local path.
// A failed file record carries the one-line reason of the failure.
type auditFrame struct {
	Kind          string `json:"kind,omitempty"`
	Phase         string `json:"phase"`
	ID            uint64 `json:"id"`
	Dir           string `json:"dir,omitempty"`
	Path          string `json:"path,omitempty"`
	Target        string `json:"target,omitempty"`
	Text          string `json:"text,omitempty"`
	TextSHA256    string `json:"text_sha256,omitempty"`
	Exit          int    `json:"exit,omitempty"`
	Bytes         int64  `json:"bytes,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SHA256Skipped string `json:"sha256_skipped,omitempty"`
	Status        string `json:"status,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// FileAuditor records the two-phase audit of SFTP transfers. BeginFile
// returns only after the start record is durable; FinishFile reports whether
// the result record was acknowledged. A false return must stop the transfer
// (or surface it as failed) and pauses the session audit gate.
type FileAuditor interface {
	BeginFile(ctx context.Context, dir, path string) (uint64, error)
	// FinishFile reports the outcome of one transfer. reason carries the
	// one-line failure text and is empty for a completed transfer.
	FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha256sum, shaSkipped, status, reason string) bool
	// BeginFileCmd records a destructive FileCmd (remove/rmdir/rename/
	// truncate/symlink/link) and returns once the start is durable. The
	// operation must not touch the filesystem before this returns nil.
	BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error)
	// FinishFileCmd records the FileCmd outcome (completed/failed). reason
	// carries the one-line failure text and is empty for a completed command.
	FinishFileCmd(ctx context.Context, id uint64, op, path, target, status, reason string) bool
	// AbandonFile settles a transfer that ended without an outcome. While the
	// session is still alive it writes an unknown result carrying the reason, so
	// the relay clears that pending record; leaving it open costs one of the 64
	// per-session pending file records per interrupt, until every later file
	// start is refused. When the session is ending it only releases the local
	// slot and the relay's close sweep writes the unknown record instead.
	AbandonFile(ctx context.Context, id uint64, dir, path, reason string)
	// FileFamilyAllowed reports the negotiation verdict for the whole file
	// family: the relay declared proto.CapabilityFileAudit, or the operator
	// opted into --allow-legacy-file-audit. Delivery entries that must refuse
	// before touching any local resource - a write-path slot, a directory
	// creation - consult it; BeginFile and BeginFileCmd re-check the same
	// verdict as the single gate that also spends the audit slot.
	FileFamilyAllowed() bool
}

// Sentinel errors for a refused audit gate.
var (
	// errAuditUnavailable means the audit channel cannot confirm records
	// (a failed write, a timeout, or a hard pause).
	errAuditUnavailable = errors.New("审计通道不可用")
	// errAuditBackpressure marks a start refused because the previous result
	// was still unconfirmed after the bounded wait. The concrete refusal is a
	// backpressureError that names the wait bound; callers keep matching the
	// sentinel with errors.Is.
	errAuditBackpressure = errors.New("上一条审计结果在等待期内未落盘确认")
	// errAuditRefused marks a start the relay refused because the session
	// already has the maximum number of pending audit records. Only this
	// operation is refused; the session and its audit channel stay usable.
	errAuditRefused = errors.New("会话在途审计记录已满，本次操作被拒")
	// errAuditRecordTooLarge marks a start whose frame Dispatch refused before
	// sending (the payload was over the control-frame limit). No record exists
	// on the relay and no ack can ever arrive, so only this operation fails
	// and the gate is not paused.
	errAuditRecordTooLarge = errors.New("审计记录超过控制帧上限，本次操作被拒")
	// errFileAuditUnsupportedRelay refuses a file-family operation before it
	// starts when the relay's registered frame did not declare the file audit
	// capability (proto.CapabilityFileAudit). Sending anyway would let a relay
	// from before kind routing mis-record the frame as a command and answer
	// with a missing-kind ack the file begin can never match, so the begin
	// would time out and softly pause the whole session for an outage that
	// never happened. This refusal is a negotiation outcome: it sends no frame,
	// takes no transfer slot, and pauses nothing; commands keep working. A
	// relay that does route file frames but does not advertise it is refused
	// too - the handshake cannot tell the two apart. The text lives in
	// internal/msg (HostFileAuditUnsupported).
	errFileAuditUnsupportedRelay = errors.New(msg.HostFileAuditUnsupported())
)

// backpressureError is the refusal for a start whose previous result did not
// land within the wait. The message carries the bound so an operator can tell a
// slow acknowledgement (wait timed out, the session stays usable) from an audit
// outage.
type backpressureError struct {
	timeout time.Duration
}

func (e *backpressureError) Error() string {
	return "上一条审计结果在 " + e.timeout.String() + " 内未落盘确认"
}

// Is matches the sentinel so errors.Is(err, errAuditBackpressure) keeps
// working even though the message varies with the configured timeout.
func (e *backpressureError) Is(target error) bool {
	return target == errAuditBackpressure
}

// ackKey identifies one in-flight audit record by kind and id.
type ackKey struct {
	kind string
	id   uint64
}

func normalizeKind(kind string) string {
	if kind == "" {
		return auditKindCommand
	}
	return kind
}

// auditGate blocks command execution and file transfers until the relay
// acknowledges that the start record is durable. After an ack timeout it
// pauses accepting new work until a late ack proves the channel recovered.
type auditGate struct {
	conn    *Conn
	timeout time.Duration

	mu             sync.Mutex
	pendingStarts  map[ackKey]chan struct{}
	pendingResults map[ackKey]chan struct{}
	paused         bool
	hardPaused     bool
	// lateSettle remembers the start frames the host aborted without ever
	// seeing their ack, keyed by (kind, id), so the late ack that finally
	// arrives can settle the relay's in-flight record instead of leaving it
	// running until the session close sweep. lateSettleOrder gives the FIFO
	// eviction order once maxLateSettle entries accumulate; both are guarded
	// by mu.
	lateSettle      map[ackKey][]byte
	lateSettleOrder []ackKey
	// resultCleared wakes starts waiting for an in-flight result ack. It is
	// tied to mu so the check and the wait cannot race with the ack pump.
	resultCleared *sync.Cond
	// onPause surfaces audit timeouts and hard pauses to the local UI/log.
	onPause func(reason string)

	fileSeq       atomic.Uint64
	openTransfers atomic.Int64
}

// maxLateSettle bounds the aborted-start bookkeeping: a session that loses
// every ack in a long outage could otherwise grow it without limit. Evicting
// an entry only degrades that one record to today's behavior (the relay's
// close sweep settles it at session end).
const maxLateSettle = 128

func newAuditGate(conn *Conn, timeout time.Duration) *auditGate {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	g := &auditGate{
		conn:           conn,
		timeout:        timeout,
		pendingStarts:  make(map[ackKey]chan struct{}),
		pendingResults: make(map[ackKey]chan struct{}),
		lateSettle:     make(map[ackKey][]byte),
	}
	g.resultCleared = sync.NewCond(&g.mu)
	return g
}

// begin sends the command start record and waits for the relay ack. It
// reports whether the command may execute.
func (g *auditGate) begin(ctx context.Context, id uint64, command string) bool {
	return g.startCommand(ctx, id, command) == nil
}

// startCommand is begin with the refusal reason, so the shell channel can
// distinguish an audit outage from result backpressure.
func (g *auditGate) startCommand(ctx context.Context, id uint64, command string) error {
	text, sum := auditCommandText(command)
	payload, _ := json.Marshal(auditFrame{
		Kind:       auditKindCommand,
		Phase:      "start",
		ID:         id,
		Text:       text,
		TextSHA256: sum,
	})
	return g.beginKind(ctx, auditKindCommand, id, payload)
}

// maxAuditCommandText bounds how much of an over-long command the audit start
// frame carries. A full command whose JSON encoding fits the control-frame
// budget is recorded verbatim; a longer one is cut at a rune boundary, and the
// full SHA-256 below still makes the record verifiable.
const maxAuditCommandText = 8 << 10

// truncatedCommandMarker ends a recorded command cut short by
// maxAuditCommandText, so an audit reader knows the text is incomplete. The
// value is shared on the protocol layer because the console sink must recognize
// the same marker when judging request identity (proto.AuditTruncatedCommandMarker).
const truncatedCommandMarker = proto.AuditTruncatedCommandMarker

// truncatedPathMarker ends a recorded path/target cut short to keep a file
// audit frame inside the control-frame budget.
const truncatedPathMarker = "…（路径过长，已截断）"

// auditCommandText returns the text and SHA-256 to record for one command. The
// hash always covers the complete command. The text is shortened for a command
// whose JSON encoding would push the start frame past the control-frame limit:
// a command full of quotes or backslashes can double when escaped, and an
// oversized frame write would otherwise tear the session down.
func auditCommandText(command string) (text, sha string) {
	sum := sha256.Sum256([]byte(command))
	sha = hex.EncodeToString(sum[:])
	if encodedJSONLen(command) <= proto.MaxControlFrame-2048 {
		return command, sha
	}
	return truncateRunes(command, maxAuditCommandText) + truncatedCommandMarker, sha
}

// encodedJSONLen returns the byte length of s once JSON-encoded (the string's
// own quoted form), which is what the wire frame carries.
func encodedJSONLen(s string) int {
	raw, err := json.Marshal(s)
	if err != nil {
		return len(s)
	}
	if len(raw) < 2 {
		return len(s)
	}
	return len(raw) - 2
}

// auditPathBudget and auditTargetBudget bound the JSON-encoded size of a file
// audit frame's path and target. Together they leave room for the rest of the
// frame (kind, dir, id, sha256, reason, ...) inside proto.MaxControlFrame. A
// value over its budget is cut at a rune boundary and ends with
// truncatedPathMarker: Dispatch refuses an oversized frame before it is sent,
// and because no ack can ever arrive for a frame that was never sent, the
// abort that follows would leave the session softly paused for good.
const (
	auditPathBudget   = (proto.MaxControlFrame - 4096) * 2 / 3
	auditTargetBudget = (proto.MaxControlFrame - 4096) / 3
)

// auditFilePaths keeps a file audit frame's path and target inside the
// control-frame budget, truncating over-long values the same way
// auditCommandText cuts an over-long command.
func auditFilePaths(path, target string) (string, string) {
	if encodedJSONLen(path) <= auditPathBudget && encodedJSONLen(target) <= auditTargetBudget {
		return path, target
	}
	return truncateToJSONLen(path, truncatedPathMarker, auditPathBudget),
		truncateToJSONLen(target, truncatedPathMarker, auditTargetBudget)
}

// truncateToJSONLen returns the longest prefix of s, cut at a rune boundary,
// whose JSON-encoded length plus marker is at most max bytes.
func truncateToJSONLen(s, marker string, max int) string {
	if encodedJSONLen(s)+encodedJSONLen(marker) <= max {
		return s
	}
	lo, hi := 0, len(s)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if encodedJSONLen(truncateRunes(s, mid))+encodedJSONLen(marker) <= max {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return truncateRunes(s, lo) + marker
}

// truncateRunes cuts s to at most max bytes without splitting a UTF-8 rune.
func truncateRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// beginKind is the shared start-gate path: it registers the pending record,
// sends the frame and waits for the acknowledgement.
func (g *auditGate) beginKind(ctx context.Context, kind string, id uint64, payload []byte) error {
	if g.conn.AuditFailed() {
		return errAuditUnavailable
	}
	key := ackKey{kind, id}
	ch, err := g.admitStart(ctx, key)
	if err != nil {
		return err
	}
	// Register for this start's refusal before the frame leaves, so the relay's
	// refusal cannot arrive before there is a waiter to close. The channel is
	// per (kind, id): no other begin can take this wake-up.
	refused := g.conn.watchStartRefusal(kind, id)
	defer g.conn.unwatchStartRefusal(kind, id)

	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = g.conn.SendControl(sendCtx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
	cancel()
	if err != nil {
		if errors.Is(err, proto.ErrControlFrameTooLarge) {
			// Dispatch refused the frame locally before it reached the relay:
			// there is no pending record on the relay side and no ack can ever
			// arrive, so fail this operation alone and leave the gate usable.
			g.abortRefused(kind, id)
			return errAuditRecordTooLarge
		}
		g.abortTracked(kind, id, payload)
		return errAuditUnavailable
	}

	timer := time.NewTimer(g.timeout)
	defer timer.Stop()
	for {
		select {
		case <-ch:
			return nil
		case <-g.conn.AuditSeen():
			g.mu.Lock()
			delete(g.pendingStarts, key)
			g.paused = true
			g.hardPaused = true
			// Same wake as hardPause: waiting starts report the outage at once.
			g.resultCleared.Broadcast()
			g.mu.Unlock()
			return errAuditUnavailable
		case <-refused:
			// A per-session pending-cap refusal wakes only the begin whose
			// (kind, id) it names: that start fails and the gate is not paused.
			g.abortRefused(kind, id)
			return errAuditRefused
		case <-ctx.Done():
			if g.abortTracked(kind, id, payload) {
				return errAuditUnavailable
			}
			return nil
		case <-timer.C:
			if g.abortTracked(kind, id, payload) {
				return errAuditUnavailable
			}
			return nil
		}
	}
}

// abortRefused drops the pending start of an operation the relay refused
// because the session's pending-record cap was reached. Unlike abort it does
// not pause the gate: the audit channel is healthy and later operations may
// proceed once records settle.
func (g *auditGate) abortRefused(kind string, id uint64) {
	g.mu.Lock()
	delete(g.pendingStarts, ackKey{kind, id})
	g.mu.Unlock()
}

// admitStart registers the pending start for key, first waiting for any
// in-flight result record to be acknowledged. An agent issuing commands and
// transfers back to back hits this constantly: the previous result's ack is
// still on the wire when the next unit of work arrives, so refusing outright
// turned a transport race into a user-visible failure. The wait is bounded by
// the audit timeout and ends early when the session context ends.
//
// The lock is not held while waiting because RunAcks needs it to drain the
// result count. The wait predicate and admission share one critical section,
// so no new start is admitted while a result is still unconfirmed; the order
// of the frames sent after admission is the caller's (and the relay's
// per-session frame order), not something admission can promise.
func (g *auditGate) admitStart(ctx context.Context, key ackKey) (chan struct{}, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// A paused gate is an outage, not backpressure: report it before waiting
	// and before starting the watcher goroutine below.
	if g.paused {
		return nil, errAuditUnavailable
	}
	if len(g.pendingResults) == 0 {
		return g.admitLocked(key)
	}

	// sync.Cond only wakes on a broadcast, so a watcher ends the wait on the
	// timeout or the session context. Reading the flag under the lock keeps it
	// consistent with cond.Wait's atomic unlock.
	var expired atomic.Bool
	interrupted := make(chan struct{})
	defer close(interrupted)
	go func() {
		timer := time.NewTimer(g.timeout)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
			expired.Store(true)
		case <-interrupted:
			return
		}
		g.mu.Lock()
		g.resultCleared.Broadcast()
		g.mu.Unlock()
	}()

	// The wait watches only the result count, the pause state, this wait's own
	// timer and the session context. It deliberately does not select on the
	// connection's audit failure channels or share a deadline with the start
	// ack below: when the relay control write stalls, the result's own ack
	// timer has already started before this wait. Admission wait and start ack
	// are each bounded by AuditTimeout, and the control-frame write itself has
	// a separate 10s bound, so one begin is bounded by about
	// 2×AuditTimeout + 10s (roughly 30s by default). Folding these waits into
	// one deadline is out of scope for this predicate.
	for len(g.pendingResults) > 0 {
		// A paused gate reports the outage, not the wait: a soft pause (an ack
		// timeout) or a hard pause that lands while a result is pending makes
		// errAuditUnavailable the accurate refusal.
		if g.paused {
			return nil, errAuditUnavailable
		}
		// An ending session outranks the timeout: the watcher's own select
		// cannot tell when both are ready, so the loop decides the precedence.
		if ctx.Err() != nil {
			return nil, errAuditUnavailable
		}
		if expired.Load() {
			return nil, &backpressureError{timeout: g.timeout}
		}
		g.resultCleared.Wait()
	}
	return g.admitLocked(key)
}

// admitLocked registers the pending start. The caller must hold g.mu.
func (g *auditGate) admitLocked(key ackKey) (chan struct{}, error) {
	if g.paused {
		return nil, errAuditUnavailable
	}
	ch := make(chan struct{}, 1)
	g.pendingStarts[key] = ch
	return ch, nil
}

// signalResultsClearedLocked wakes starts waiting on the previous result. The
// caller must hold g.mu.
func (g *auditGate) signalResultsClearedLocked() {
	if len(g.pendingResults) == 0 {
		g.resultCleared.Broadcast()
	}
}

// abort cancels a pending start after a send failure, timeout or session end.
// It returns false when the start was already settled by its acknowledgement
// (the pending entry is gone and the gate is not hard-paused): when the ack
// and the timeout race, the select can take the timeout branch even though
// the ack already removed the pending entry and cleared the soft pause, and
// pausing again would leave a permanent soft pause with nothing left to clear
// it. It returns true when this call paused the gate or the gate is already
// hard-paused.
func (g *auditGate) abort(kind string, id uint64) bool {
	return g.abortTracked(kind, id, nil)
}

// abortTracked is abort plus the late-settle bookkeeping: when it removes a
// live pending start it remembers the start frame (its payload) so a start
// ack arriving after this abort settles the relay's in-flight record instead
// of only clearing the soft pause. Callers on the begin path pass the frame
// they just sent; the plain abort wrapper keeps the legacy no-tracking
// behavior for tests that drive the gate without a frame.
func (g *auditGate) abortTracked(kind string, id uint64, payload []byte) bool {
	g.mu.Lock()
	key := ackKey{kind, id}
	if _, pending := g.pendingStarts[key]; !pending {
		hard := g.hardPaused
		g.mu.Unlock()
		return hard
	}
	delete(g.pendingStarts, key)
	g.rememberLateSettleLocked(key, payload)
	wasPaused := g.paused
	g.paused = true
	// Wake result waiters so a paused gate reports the outage instead of
	// sitting out the full backpressure timeout.
	g.resultCleared.Broadcast()
	g.mu.Unlock()
	if !wasPaused {
		g.notifyPause(msg.HostAuditPausedStart())
	}
	return true
}

// rememberLateSettleLocked records one aborted start for late-ack settling,
// evicting the oldest entry past the bound (an evicted record degrades to the
// relay's close-sweep settlement, which is today's behavior). The caller must
// hold g.mu.
func (g *auditGate) rememberLateSettleLocked(key ackKey, payload []byte) {
	if g.lateSettle == nil {
		g.lateSettle = make(map[ackKey][]byte)
	}
	if _, dup := g.lateSettle[key]; dup {
		return
	}
	for len(g.lateSettleOrder) >= maxLateSettle {
		oldest := g.lateSettleOrder[0]
		g.lateSettleOrder = g.lateSettleOrder[1:]
		delete(g.lateSettle, oldest)
	}
	// The frame is copied because the caller owns the marshal buffer; the
	// settle path reads it later, possibly after the begin returns.
	raw := make([]byte, len(payload))
	copy(raw, payload)
	g.lateSettle[key] = raw
	g.lateSettleOrder = append(g.lateSettleOrder, key)
}

// lateStartAckReason is the fixed audit reason recorded when a start ack
// reaches the host after its begin already timed out: the ack proves the
// relay persisted the start, and the host knows the operation never ran, so
// the record is settled as an unknown result with this reason. The literal
// is a kind-2 fixed phrase quoted verbatim by docs/audit.md and docs/i18n.md
// (not routed through internal/msg).
const lateStartAckReason = "审计确认迟到，操作未执行"

// abortResult drops a result wait whose session context ended. The session is
// gone, so there is nothing left to pause; the point is to return promptly so
// the subsystem can finish.
func (g *auditGate) abortResult(kind string, id uint64) {
	g.mu.Lock()
	delete(g.pendingResults, ackKey{kind, id})
	g.paused = true
	g.signalResultsClearedLocked()
	g.mu.Unlock()
}

// hardPause stops all further commands and file transfers for the rest of
// the session.
func (g *auditGate) hardPause(kind string, id uint64) {
	g.mu.Lock()
	delete(g.pendingStarts, ackKey{kind, id})
	delete(g.pendingResults, ackKey{kind, id})
	already := g.hardPaused
	g.paused = true
	g.hardPaused = true
	// Wake waiting starts so they see the hard pause instead of sitting out
	// the full backpressure timeout.
	g.resultCleared.Broadcast()
	g.mu.Unlock()
	if !already {
		g.notifyPause(msg.HostAuditPausedAll())
	}
}

func (g *auditGate) notifyPause(reason string) {
	if g.onPause != nil {
		g.onPause(reason)
	}
}

// Ack records a relay acknowledgement for a command. A late start ack after
// a timeout clears the soft pause and settles the relay's in-flight record
// (see ack). Production acknowledgements flow through RunAcks with the
// session context; Ack is the direct-injection convenience (tests, and any
// future caller that has no session context to hand).
func (g *auditGate) Ack(id uint64, phase string) {
	g.ack(context.Background(), auditKindCommand, id, phase)
}

// ack records a relay acknowledgement for one kind. A start ack whose pending
// entry the host already dropped (an ack that timed out) is not only the
// proof that the channel recovered: it proves the start record is durable on
// the relay, so the gate must settle that (kind, id) with an unknown result -
// otherwise the record shows running on the audit page and one slot of the
// relay's per-session pending cap stays occupied until the close sweep.
func (g *auditGate) ack(ctx context.Context, kind string, id uint64, phase string) {
	kind = normalizeKind(kind)
	key := ackKey{kind, id}
	g.mu.Lock()
	if phase == "result" {
		if ch, ok := g.pendingResults[key]; ok {
			delete(g.pendingResults, key)
			close(ch)
			g.signalResultsClearedLocked()
		}
		g.mu.Unlock()
		return
	}
	var settle []byte
	if ch, ok := g.pendingStarts[key]; ok {
		delete(g.pendingStarts, key)
		close(ch)
	} else if raw, remembered := g.lateSettle[key]; remembered {
		delete(g.lateSettle, key)
		g.forgetLateSettleOrderLocked(key)
		settle = raw
	}
	if !g.hardPaused {
		g.paused = false
	}
	g.mu.Unlock()
	if settle != nil {
		// The settle send waits for its own result ack, which this very pump
		// delivers, so it must not run inline on the pump goroutine.
		go g.settleLateStart(ctx, kind, id, settle)
	}
}

// forgetLateSettleOrderLocked drops one key from the FIFO eviction order. The
// caller must hold g.mu.
func (g *auditGate) forgetLateSettleOrderLocked(key ackKey) {
	for i, k := range g.lateSettleOrder {
		if k == key {
			g.lateSettleOrder = append(g.lateSettleOrder[:i], g.lateSettleOrder[i+1:]...)
			return
		}
	}
}

// settleLateStart reports the unknown result that frees the relay's pending
// record for an aborted start whose ack arrived late. Command frames reuse the
// interrupted-command result shape; file frames keep the start's dir/path
// (and FileCmd target) so the result line reconciles on its own, and carry no
// bytes or sha because the operation never ran.
func (g *auditGate) settleLateStart(ctx context.Context, kind string, id uint64, startPayload []byte) {
	frame := auditFrame{
		Kind:   kind,
		Phase:  "result",
		ID:     id,
		Status: "unknown",
		Reason: lateStartAckReason,
	}
	if kind == auditKindFile {
		var start auditFrame
		if err := json.Unmarshal(startPayload, &start); err == nil {
			frame.Dir, frame.Path, frame.Target = start.Dir, start.Path, start.Target
		}
	}
	payload, err := json.Marshal(frame)
	if err != nil {
		// Unreachable for this frame shape; if it ever fires, leave the record
		// to the relay's close sweep instead of sending a malformed frame.
		return
	}
	g.resultKind(ctx, kind, id, payload)
}

// RunAcks pumps relay acknowledgements into the gate until ctx ends.
func (g *auditGate) RunAcks(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-g.conn.Acks():
			g.ack(ctx, a.Kind, a.ID, a.Phase)
		}
	}
}

// result sends the command result record and waits for the relay to confirm
// it is durable. The next command is not accepted until that ack arrives; a
// write failure, a missing ack, or the session ending pauses the gate.
func (g *auditGate) result(ctx context.Context, id uint64, exit int) bool {
	payload, _ := json.Marshal(auditFrame{Kind: auditKindCommand, Phase: "result", ID: id, Exit: exit})
	return g.resultKind(ctx, auditKindCommand, id, payload)
}

// resultAfterRelease is result with a hook that frees the caller's admission
// slot after the pending result is registered. The shell handler uses it to
// release the in-flight request count only once a new start would see the
// pending result and wait.
func (g *auditGate) resultAfterRelease(ctx context.Context, id uint64, exit int, release func()) bool {
	payload, _ := json.Marshal(auditFrame{Kind: auditKindCommand, Phase: "result", ID: id, Exit: exit})
	return g.resultKindAfterRelease(ctx, auditKindCommand, id, payload, release)
}

// resultAbortedAfterRelease reports an interrupted command's outcome as
// unknown with a reason, freeing the caller's admission slot only after the
// pending result is registered (the same ordering resultAfterRelease uses).
// The relay settles the pending start record as an unknown result and clears
// it; leaving the record for the relay's close sweep would let repeated
// interrupts fill the per-session pending cap (64) and make every later start
// in the session fail with a refusal that hard-pauses it.
func (g *auditGate) resultAbortedAfterRelease(ctx context.Context, id uint64, reason string, release func()) bool {
	payload, _ := json.Marshal(auditFrame{
		Kind:   auditKindCommand,
		Phase:  "result",
		ID:     id,
		Status: "unknown",
		Reason: reason,
	})
	return g.resultKindAfterRelease(ctx, auditKindCommand, id, payload, release)
}

func (g *auditGate) resultKind(ctx context.Context, kind string, id uint64, payload []byte) bool {
	return g.resultKindAfterRelease(ctx, kind, id, payload, nil)
}

// resultKindAfterRelease registers the pending result, runs release (when
// set), then sends the result frame and waits for its ack. Registering before
// release means a slot or in-flight count freed by release cannot admit a new
// start ahead of this result: admitStart sees the pending result and waits,
// so the relay never receives the next start while this session is already at
// its per-session pending cap.
func (g *auditGate) resultKindAfterRelease(ctx context.Context, kind string, id uint64, payload []byte, release func()) bool {
	key := ackKey{kind, id}
	g.mu.Lock()
	ch := make(chan struct{}, 1)
	g.pendingResults[key] = ch
	g.mu.Unlock()
	if release != nil {
		release()
	}
	// Register for this result's refusal before the frame leaves, so the
	// relay's refusal cannot arrive before there is a waiter to close. The
	// channel is per (kind, id): no other result can take this wake-up.
	refused := g.conn.watchResultRefusal(kind, id)
	defer g.conn.unwatchResultRefusal(kind, id)

	written := false
	for attempt := 0; attempt < 2; attempt++ {
		sendCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := g.conn.SendControl(sendCtx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
		cancel()
		if err == nil {
			written = true
			break
		}
	}
	if !written {
		g.hardPause(kind, id)
		return false
	}

	timer := time.NewTimer(g.timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-refused:
		// The relay refused this result by name: its start is no longer
		// pending (the session's close sweep already settled the record as
		// unknown), so no ack will come. The refusal names this record, so
		// it is not an audit outage: end the wait without pausing the
		// session.
		g.settleRefusedResult(kind, id)
		return false
	case <-ctx.Done():
		g.abortResult(kind, id)
		return false
	case <-g.conn.AuditSeen():
		g.hardPause(kind, id)
		return false
	case <-timer.C:
		g.hardPause(kind, id)
		return false
	}
}

// settleRefusedResult drops a result wait the relay refused by name without
// pausing the gate: the channel is healthy, only this record is gone.
func (g *auditGate) settleRefusedResult(kind string, id uint64) {
	g.mu.Lock()
	delete(g.pendingResults, ackKey{kind, id})
	g.signalResultsClearedLocked()
	g.mu.Unlock()
}

// BeginFileCmd audits one destructive FileCmd start. The id shares the file
// sequence, so a session never reuses an id across transfers and commands.
// Like BeginFile it holds one open-transfer slot until FinishFileCmd (the
// relay counts transfers and FileCmds against the same per-session pending
// cap of 64, so the host's own admission bound has to cover both).
func (g *auditGate) BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error) {
	// Refuse the file family before any state is touched when the relay did not
	// declare the capability and the operator did not opt in: no slot taken, no
	// id consumed, no frame sent, no gate pause. See errFileAuditUnsupportedRelay
	// and Conn.fileFamilyAllowed for the --allow-legacy-file-audit escape.
	if !g.conn.fileFamilyAllowed() {
		return 0, errFileAuditUnsupportedRelay
	}
	if !g.acquireTransferSlot() {
		return 0, errTooManyTransfers
	}
	path, target = auditFilePaths(path, target)
	id := g.fileSeq.Add(1)
	payload, _ := json.Marshal(auditFrame{
		Kind:   auditKindFile,
		Phase:  "start",
		ID:     id,
		Dir:    op,
		Path:   path,
		Target: target,
	})
	if err := g.beginKind(ctx, auditKindFile, id, payload); err != nil {
		g.releaseTransferSlot()
		return 0, err
	}
	return id, nil
}

// FinishFileCmd audits one destructive FileCmd outcome and releases the
// open-transfer slot once the pending result is registered. It carries no byte
// count or checksum because these operations do not move file content.
func (g *auditGate) FinishFileCmd(ctx context.Context, id uint64, op, path, target, status, reason string) bool {
	path, target = auditFilePaths(path, target)
	payload, _ := json.Marshal(auditFrame{
		Kind:   auditKindFile,
		Phase:  "result",
		ID:     id,
		Dir:    op,
		Path:   path,
		Target: target,
		Status: status,
		Reason: reason,
	})
	return g.resultKindAfterRelease(ctx, auditKindFile, id, payload, g.releaseTransferSlot)
}

// AbandonFile settles a dropped transfer: an unknown result with the reason
// while the session is alive (same contract as the interrupted command in
// resultAbortedAfterRelease), or only the slot release when the session is
// ending, where the relay's close sweep owns the unknown record. The return
// value of the result write is deliberately ignored: the transfer is already
// over, and an unconfirmed result takes the gate's existing pause path.
func (g *auditGate) AbandonFile(ctx context.Context, id uint64, dir, path, reason string) {
	if ctx.Err() != nil {
		g.releaseTransferSlot()
		return
	}
	path, _ = auditFilePaths(path, "")
	payload, _ := json.Marshal(auditFrame{
		Kind:   auditKindFile,
		Phase:  "result",
		ID:     id,
		Dir:    dir,
		Path:   path,
		Status: "unknown",
		Reason: reason,
	})
	g.resultKindAfterRelease(ctx, auditKindFile, id, payload, g.releaseTransferSlot)
}

// MaxOpenFileTransfers bounds how many audited file handles one session may
// hold at once, so an approved operator cannot exhaust the relay's audit
// bookkeeping or the host's file descriptors in one burst. It is a variable so
// tests can exercise the limit without 65 concurrent transfers.
var MaxOpenFileTransfers int64 = 64

// errTooManyTransfers refuses a new transfer when the session already holds
// the maximum number of audited handles.
var errTooManyTransfers = errors.New("并发文件传输过多")

// BeginFile records a file transfer start and returns its per-session id once
// the record is durable. The transfer must not touch file data before this
// returns nil.
func (g *auditGate) BeginFile(ctx context.Context, dir, path string) (uint64, error) {
	// Refuse the file family before any state is touched when the relay did not
	// declare the capability and the operator did not opt in: no slot taken, no
	// id consumed, no frame sent, no gate pause. See errFileAuditUnsupportedRelay
	// and Conn.fileFamilyAllowed for the --allow-legacy-file-audit escape.
	if !g.conn.fileFamilyAllowed() {
		return 0, errFileAuditUnsupportedRelay
	}
	if !g.acquireTransferSlot() {
		return 0, errTooManyTransfers
	}
	path, _ = auditFilePaths(path, "")
	id := g.fileSeq.Add(1)
	payload, _ := json.Marshal(auditFrame{
		Kind:  auditKindFile,
		Phase: "start",
		ID:    id,
		Dir:   dir,
		Path:  path,
	})
	if err := g.beginKind(ctx, auditKindFile, id, payload); err != nil {
		g.releaseTransferSlot()
		return 0, err
	}
	return id, nil
}

func (g *auditGate) acquireTransferSlot() bool {
	if g.openTransfers.Add(1) <= MaxOpenFileTransfers {
		return true
	}
	g.openTransfers.Add(-1)
	return false
}

func (g *auditGate) releaseTransferSlot() {
	if g.openTransfers.Add(-1) < 0 {
		g.openTransfers.Store(0)
	}
}

// FinishFile records a file transfer result and waits for the relay ack. A
// false return means the result is not durable: the transfer must report an
// error and the gate stays paused.
func (g *auditGate) FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha256sum, shaSkipped, status, reason string) bool {
	path, _ = auditFilePaths(path, "")
	payload, _ := json.Marshal(auditFrame{
		Kind:          auditKindFile,
		Phase:         "result",
		ID:            id,
		Dir:           dir,
		Path:          path,
		Bytes:         bytes,
		SHA256:        sha256sum,
		SHA256Skipped: shaSkipped,
		Status:        status,
		Reason:        reason,
	})
	return g.resultKindAfterRelease(ctx, auditKindFile, id, payload, g.releaseTransferSlot)
}

// FileFamilyAllowed carries the session's negotiation verdict to the delivery
// entries that must refuse before taking a local resource. The verdict itself
// lives on the Conn (fileFamilyAllowed); BeginFile and BeginFileCmd consult
// the same function, so the probe and the gate can never disagree.
func (g *auditGate) FileFamilyAllowed() bool { return g.conn.fileFamilyAllowed() }

var _ FileAuditor = (*auditGate)(nil)
