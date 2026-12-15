package relay

import (
	"context"
	"io"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// bridge copies SSH bytes in both directions between the two Dispatch
// streams. A finished copy tears the session down: there is no reconnect and
// no half-open tunnel.
func (h *Handler) bridge(sessionID string, host, agent *peer) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(agent.stream(), host.stream())
		h.hostGone(sessionID, host)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(host.stream(), agent.stream())
		h.agentGone(sessionID, agent)
		done <- struct{}{}
	}()
	<-done
}

func writePeer(ctx context.Context, p *peer, f proto.Frame) error {
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return p.dispatch.SendControl(writeCtx, f)
}
