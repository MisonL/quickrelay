package relay

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
)

// peer is one live WebSocket connection (host or agent).
type peer struct {
	id string
	ws *websocket.Conn
	pc *proto.Conn
}

func newPeer(id string, ws *websocket.Conn) *peer {
	return &peer{id: id, ws: ws, pc: proto.NewConn(ws)}
}

// closeInfo is the payload of a close control frame.
type closeInfo struct {
	Reason string `json:"reason"`
}

func withTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// closeWithReason sends a close control frame and then closes the socket.
func closeWithReason(p *peer, reason string) {
	ctx, cancel := withTimeout(2 * time.Second)
	defer cancel()
	raw, _ := json.Marshal(closeInfo{Reason: reason})
	_ = p.pc.WriteFrame(ctx, proto.Frame{Type: proto.FrameClose, JSON: raw})
	_ = p.ws.Close(websocket.StatusNormalClosure, reason)
}

// heartbeat pings p every 30s until ctx is cancelled, and closes the socket
// when a ping round trip fails.
func heartbeat(ctx context.Context, p *peer) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pingCtx, cancel := withTimeout(10 * time.Second)
			err := p.ws.Ping(pingCtx)
			cancel()
			if err != nil {
				log.Printf("relay: heartbeat ping failed for session %s", Fingerprint(p.id))
				_ = p.ws.CloseNow()
				return
			}
		}
	}
}

// forwardBinary copies one binary frame to the counterpart connection.
func forwardBinary(dst *peer, f proto.Frame) {
	if dst == nil {
		return
	}
	ctx, cancel := withTimeout(10 * time.Second)
	defer cancel()
	if err := dst.pc.WriteFrame(ctx, f); err != nil {
		log.Printf("relay: forward to session %s failed: %v", Fingerprint(dst.id), err)
		_ = dst.ws.CloseNow()
	}
}

// sendAgentPubkey sends the agent's SSH public key to the host.
func sendAgentPubkey(host *peer, pubkey string) {
	if host == nil || pubkey == "" {
		return
	}
	raw, err := json.Marshal(pubkeyPayload{Pubkey: pubkey})
	if err != nil {
		return
	}
	ctx, cancel := withTimeout(10 * time.Second)
	defer cancel()
	if err := host.pc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAgentPubkey, JSON: raw}); err != nil {
		log.Printf("relay: send agent-pubkey to session %s failed: %v", Fingerprint(host.id), err)
		_ = host.ws.CloseNow()
	}
}
