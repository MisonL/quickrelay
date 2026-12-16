package relay

import (
	"context"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// bridge copies SSH bytes in both directions between the two Dispatch
// streams. A finished copy tears the session down: there is no reconnect and
// no half-open tunnel.
func (h *Handler) bridge(sessionID string, host, agent *peer) {
	done := make(chan struct{}, 2)
	go func() {
		h.copyDirection(sessionID, host, agent)
		done <- struct{}{}
	}()
	go func() {
		h.copyDirection(sessionID, agent, host)
		done <- struct{}{}
	}()
	<-done
}

// copyDirection forwards SSH bytes from one peer to the other and reports the
// side that actually dropped: a failed read ends "from" and a failed write
// ends "to", because a broken destination is exactly what a dead reader looks
// like from here. The close reason must follow the real direction; stopping
// either copy would otherwise be blamed on the wrong peer.
func (h *Handler) copyDirection(sessionID string, from, to *peer) {
	buf := make([]byte, 32*1024)
	for {
		n, readErr := from.stream().Read(buf)
		if n > 0 {
			if _, writeErr := to.stream().Write(buf[:n]); writeErr != nil {
				h.peerGone(sessionID, to)
				return
			}
		}
		if readErr != nil {
			h.peerGone(sessionID, from)
			return
		}
	}
}

func (h *Handler) peerGone(sessionID string, p *peer) {
	if p.role == peerHost {
		h.hostGone(sessionID)
		return
	}
	h.agentGone(sessionID)
}

func writePeer(ctx context.Context, p *peer, f proto.Frame) error {
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return p.dispatch.SendControl(writeCtx, f)
}
