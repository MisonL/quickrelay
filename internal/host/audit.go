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

type ackPayload struct {
	ID uint64 `json:"id"`
}

// auditGate blocks command execution until the relay acknowledges that the
// start record is durable. After an ack timeout it pauses accepting new
// commands until a late ack proves the channel recovered.
type auditGate struct {
	conn    *Conn
	timeout time.Duration

	mu         sync.Mutex
	pending    map[uint64]chan struct{}
	paused     bool
	hardPaused bool
}

func newAuditGate(conn *Conn, timeout time.Duration) *auditGate {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &auditGate{conn: conn, timeout: timeout, pending: make(map[uint64]chan struct{})}
}

// begin sends the start record and waits for the relay ack. It reports
// whether the command may execute.
func (g *auditGate) begin(ctx context.Context, id uint64, command string) bool {
	if g.conn.AuditFailed() {
		return false
	}
	g.mu.Lock()
	if g.paused {
		g.mu.Unlock()
		return false
	}
	ch := make(chan struct{}, 1)
	g.pending[id] = ch
	g.mu.Unlock()

	sum := sha256.Sum256([]byte(command))
	payload, _ := json.Marshal(auditFrame{
		Phase:      "start",
		ID:         id,
		Text:       command,
		TextSHA256: hex.EncodeToString(sum[:]),
	})
	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := g.conn.FrameConn().WriteFrame(sendCtx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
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
		delete(g.pending, id)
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
	delete(g.pending, id)
	g.paused = true
	g.mu.Unlock()
}

// Ack records a relay acknowledgement. An ack for an already timed-out
// command clears the paused state so the next command can proceed.
func (g *auditGate) Ack(id uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ch, ok := g.pending[id]; ok {
		delete(g.pending, id)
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
		case id := <-g.conn.Acks():
			g.Ack(id)
		}
	}
}

// result sends the final record; it retries once on a write failure and
// relies on the relay's per-id dedupe if both writes land.
func (g *auditGate) result(id uint64, exit int) {
	payload, _ := json.Marshal(auditFrame{Phase: "result", ID: id, Exit: exit})
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := g.conn.FrameConn().WriteFrame(ctx, proto.Frame{Type: proto.FrameCmd, JSON: payload})
		cancel()
		if err == nil {
			return
		}
	}
}
