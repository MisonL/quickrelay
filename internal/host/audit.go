package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// auditFrame is the control-frame payload for the two-phase command audit.
type auditFrame struct {
	Phase      string `json:"phase"`
	ID         uint64 `json:"id"`
	Text       string `json:"text,omitempty"`
	TextSHA256 string `json:"text_sha256,omitempty"`
	Exit       int    `json:"exit,omitempty"`
}

// auditGate blocks command execution until the relay acknowledges that the
// start record is durable. After an ack timeout it pauses accepting new
// commands until a late ack proves the channel recovered.
type auditGate struct {
	conn    *Conn
	timeout time.Duration

	mu             sync.Mutex
	pendingStarts  map[uint64]chan struct{}
	pendingResults map[uint64]chan struct{}
	paused         bool
	hardPaused     bool
	// onPause surfaces audit timeouts and hard pauses to the local UI/log.
	onPause func(reason string)
}

func newAuditGate(conn *Conn, timeout time.Duration) *auditGate {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &auditGate{
		conn:           conn,
		timeout:        timeout,
		pendingStarts:  make(map[uint64]chan struct{}),
		pendingResults: make(map[uint64]chan struct{}),
	}
}

// begin sends the start record and waits for the relay ack. It reports
// whether the command may execute.
func (g *auditGate) begin(ctx context.Context, id uint64, command string) bool {
	if g.conn.AuditFailed() {
		return false
	}
	g.mu.Lock()
	if g.paused || len(g.pendingResults) > 0 {
		g.mu.Unlock()
		return false
	}
	ch := make(chan struct{}, 1)
	g.pendingStarts[id] = ch
	g.mu.Unlock()

	sum := sha256.Sum256([]byte(command))
	payload, _ := json.Marshal(auditFrame{
		Phase:      "start",
		ID:         id,
		Text:       command,
		TextSHA256: hex.EncodeToString(sum[:]),
	})
	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := g.conn.SendControl(sendCtx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
	cancel()
	if err != nil {
		g.abort(id)
		return false
	}

	timer := time.NewTimer(g.timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-g.conn.AuditSeen():
		g.mu.Lock()
		delete(g.pendingStarts, id)
		g.paused = true
		g.hardPaused = true
		g.mu.Unlock()
		return false
	case <-ctx.Done():
		g.abort(id)
		return false
	case <-timer.C:
		g.abort(id)
		return false
	}
}

func (g *auditGate) abort(id uint64) {
	g.mu.Lock()
	delete(g.pendingStarts, id)
	wasPaused := g.paused
	g.paused = true
	g.mu.Unlock()
	if !wasPaused {
		g.notifyPause("审计确认失败，已暂停接受新命令")
	}
}

// hardPause stops all further commands for the rest of the session.
func (g *auditGate) hardPause(id uint64) {
	g.mu.Lock()
	delete(g.pendingStarts, id)
	delete(g.pendingResults, id)
	already := g.hardPaused
	g.paused = true
	g.hardPaused = true
	g.mu.Unlock()
	if !already {
		g.notifyPause("审计通道不可用，已暂停所有命令")
	}
}

func (g *auditGate) notifyPause(reason string) {
	if g.onPause != nil {
		g.onPause(reason)
	}
}

// Ack records a relay acknowledgement. A late start ack after a timeout
// clears the soft pause so the next command can proceed.
func (g *auditGate) Ack(id uint64, phase string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if phase == "result" {
		if ch, ok := g.pendingResults[id]; ok {
			delete(g.pendingResults, id)
			close(ch)
		}
		return
	}
	if ch, ok := g.pendingStarts[id]; ok {
		delete(g.pendingStarts, id)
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
			g.Ack(ack.ID, ack.Phase)
		}
	}
}

// result sends the final record and waits for the relay to confirm it is
// durable. The next command is not accepted until that ack arrives; a write
// failure or a missing ack pauses the gate.
func (g *auditGate) result(id uint64, exit int) bool {
	g.mu.Lock()
	ch := make(chan struct{}, 1)
	g.pendingResults[id] = ch
	g.mu.Unlock()

	payload, _ := json.Marshal(auditFrame{Phase: "result", ID: id, Exit: exit})
	written := false
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := g.conn.SendControl(ctx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
		cancel()
		if err == nil {
			written = true
			break
		}
	}
	if !written {
		g.hardPause(id)
		return false
	}

	timer := time.NewTimer(g.timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-g.conn.AuditSeen():
		g.hardPause(id)
		return false
	case <-timer.C:
		g.hardPause(id)
		return false
	}
}
