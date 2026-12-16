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
}

// FileAuditor records the two-phase audit of SFTP transfers. BeginFile
// returns only after the start record is durable; FinishFile reports whether
// the result record was acknowledged. A false return must stop the transfer
// (or surface it as failed) and pauses the session audit gate.
type FileAuditor interface {
	BeginFile(ctx context.Context, dir, path string) (uint64, error)
	FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha256sum, shaSkipped, status string) bool
	// BeginFileCmd records a destructive FileCmd (remove/rmdir/rename/
	// truncate/symlink/link) and returns once the start is durable. The
	// operation must not touch the filesystem before this returns nil.
	BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error)
	// FinishFileCmd records the FileCmd outcome (completed/failed).
	FinishFileCmd(ctx context.Context, id uint64, op, path, target, status string) bool
	// AbandonFile releases the local per-session slot of a transfer that ended
	// without a result. The relay marks it unknown when the session closes;
	// this writes nothing.
	AbandonFile(id uint64)
}

// Sentinel errors for a refused audit gate.
var (
	// errAuditUnavailable means the audit channel cannot confirm records
	// (a failed write, a timeout, or a hard pause).
	errAuditUnavailable = errors.New("审计通道不可用")
	// errAuditBackpressure means the previous result has not been confirmed
	// durable yet; this is a wait state, not an outage.
	errAuditBackpressure = errors.New("上一条审计结果尚未落盘确认")
)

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
	// onPause surfaces audit timeouts and hard pauses to the local UI/log.
	onPause func(reason string)

	fileSeq       atomic.Uint64
	openTransfers atomic.Int64
}

func newAuditGate(conn *Conn, timeout time.Duration) *auditGate {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &auditGate{
		conn:           conn,
		timeout:        timeout,
		pendingStarts:  make(map[ackKey]chan struct{}),
		pendingResults: make(map[ackKey]chan struct{}),
	}
}

// begin sends the command start record and waits for the relay ack. It
// reports whether the command may execute.
func (g *auditGate) begin(ctx context.Context, id uint64, command string) bool {
	return g.startCommand(ctx, id, command) == nil
}

// startCommand is begin with the refusal reason, so the shell channel can
// distinguish an audit outage from result backpressure.
func (g *auditGate) startCommand(ctx context.Context, id uint64, command string) error {
	sum := sha256.Sum256([]byte(command))
	payload, _ := json.Marshal(auditFrame{
		Kind:       auditKindCommand,
		Phase:      "start",
		ID:         id,
		Text:       command,
		TextSHA256: hex.EncodeToString(sum[:]),
	})
	return g.beginKind(ctx, auditKindCommand, id, payload)
}

// beginKind is the shared start-gate path: it registers the pending record,
// sends the frame and waits for the acknowledgement.
func (g *auditGate) beginKind(ctx context.Context, kind string, id uint64, payload []byte) error {
	if g.conn.AuditFailed() {
		return errAuditUnavailable
	}
	key := ackKey{kind, id}
	g.mu.Lock()
	if len(g.pendingResults) > 0 {
		g.mu.Unlock()
		return errAuditBackpressure
	}
	if g.paused {
		g.mu.Unlock()
		return errAuditUnavailable
	}
	ch := make(chan struct{}, 1)
	g.pendingStarts[key] = ch
	g.mu.Unlock()

	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := g.conn.SendControl(sendCtx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
	cancel()
	if err != nil {
		g.abort(kind, id)
		return errAuditUnavailable
	}

	timer := time.NewTimer(g.timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-g.conn.AuditSeen():
		g.mu.Lock()
		delete(g.pendingStarts, key)
		g.paused = true
		g.hardPaused = true
		g.mu.Unlock()
		return errAuditUnavailable
	case <-ctx.Done():
		g.abort(kind, id)
		return errAuditUnavailable
	case <-timer.C:
		g.abort(kind, id)
		return errAuditUnavailable
	}
}

func (g *auditGate) abort(kind string, id uint64) {
	g.mu.Lock()
	delete(g.pendingStarts, ackKey{kind, id})
	wasPaused := g.paused
	g.paused = true
	g.mu.Unlock()
	if !wasPaused {
		g.notifyPause("审计确认失败，已暂停接受新命令与文件传输")
	}
}

// abortResult drops a result wait whose session context ended. The session is
// gone, so there is nothing left to pause; the point is to return promptly so
// the subsystem can finish.
func (g *auditGate) abortResult(kind string, id uint64) {
	g.mu.Lock()
	delete(g.pendingResults, ackKey{kind, id})
	g.paused = true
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
	g.mu.Unlock()
	if !already {
		g.notifyPause("审计通道不可用，已暂停所有命令与文件传输")
	}
}

func (g *auditGate) notifyPause(reason string) {
	if g.onPause != nil {
		g.onPause(reason)
	}
}

// Ack records a relay acknowledgement for a command. A late start ack after
// a timeout clears the soft pause so the next unit of work can proceed.
func (g *auditGate) Ack(id uint64, phase string) {
	g.ack(auditKindCommand, id, phase)
}

// ack records a relay acknowledgement for one kind.
func (g *auditGate) ack(kind string, id uint64, phase string) {
	kind = normalizeKind(kind)
	key := ackKey{kind, id}
	g.mu.Lock()
	defer g.mu.Unlock()
	if phase == "result" {
		if ch, ok := g.pendingResults[key]; ok {
			delete(g.pendingResults, key)
			close(ch)
		}
		return
	}
	if ch, ok := g.pendingStarts[key]; ok {
		delete(g.pendingStarts, key)
		close(ch)
	}
	if !g.hardPaused {
		g.paused = false
	}
}

// RunAcks pumps relay acknowledgements into the gate until ctx ends.
func (g *auditGate) RunAcks(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ack := <-g.conn.Acks():
			g.ack(ack.Kind, ack.ID, ack.Phase)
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

func (g *auditGate) resultKind(ctx context.Context, kind string, id uint64, payload []byte) bool {
	key := ackKey{kind, id}
	g.mu.Lock()
	ch := make(chan struct{}, 1)
	g.pendingResults[key] = ch
	g.mu.Unlock()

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

// BeginFileCmd audits one destructive FileCmd start. The id shares the file
// sequence, so a session never reuses an id across transfers and commands.
func (g *auditGate) BeginFileCmd(ctx context.Context, op, path, target string) (uint64, error) {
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
		return 0, err
	}
	return id, nil
}

// FinishFileCmd audits one destructive FileCmd outcome. It carries no byte
// count or checksum because these operations do not move file content.
func (g *auditGate) FinishFileCmd(ctx context.Context, id uint64, op, path, target, status string) bool {
	payload, _ := json.Marshal(auditFrame{
		Kind:   auditKindFile,
		Phase:  "result",
		ID:     id,
		Dir:    op,
		Path:   path,
		Target: target,
		Status: status,
	})
	return g.resultKind(ctx, auditKindFile, id, payload)
}

// AbandonFile releases the open-transfer slot for a dropped transfer without
// writing a result; the relay's close sweep owns the unknown record.
func (g *auditGate) AbandonFile(uint64) {
	g.releaseTransferSlot()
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
	if !g.acquireTransferSlot() {
		return 0, errTooManyTransfers
	}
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
func (g *auditGate) FinishFile(ctx context.Context, id uint64, dir, path string, bytes int64, sha256sum, shaSkipped, status string) bool {
	g.releaseTransferSlot()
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
	})
	return g.resultKind(ctx, auditKindFile, id, payload)
}

var _ FileAuditor = (*auditGate)(nil)
