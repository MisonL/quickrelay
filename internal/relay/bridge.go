package relay

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// bridge copies SSH bytes in both directions between the two Dispatch
// streams. A finished copy tears the session down: there is no reconnect and
// no half-open tunnel. Both directions are waited for so a copy that is still
// settling its close record is covered by Handler.WaitHandlers.
func (h *Handler) bridge(sessionID string, host, agent *peer) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h.copyDirection(sessionID, host, agent)
	}()
	go func() {
		defer wg.Done()
		h.copyDirection(sessionID, agent, host)
	}()
	wg.Wait()
}

// copyDirection forwards SSH bytes from one peer to the other and reports the
// side that actually dropped: a failed read ends "from" and a failed write
// ends "to", because a broken destination is exactly what a dead reader looks
// like from here. The close reason must follow the real direction; stopping
// either copy would otherwise be blamed on the wrong peer.
func (h *Handler) copyDirection(sessionID string, from, to *peer) {
	h.copyStream(sessionID, from, to, from.stream(), to.stream())
}

// copyStream is copyDirection over plain readers and writers, so the failure
// attribution can be exercised with controlled streams.
func (h *Handler) copyStream(sessionID string, from, to *peer, src io.Reader, dst io.Writer) {
	buf := make([]byte, 32*1024)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			nw, writeErr := dst.Write(buf[:n])
			// net.Conn returns a non-nil error on a short write, but a writer
			// that quietly accepts fewer bytes than it was given is just as
			// broken as one that reports an error, so both end the peer that
			// was supposed to receive the bytes.
			if writeErr != nil || nw < n {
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

// peerGone closes the session after a copy ends. The side is chosen by the
// failing read or write, but an overflow the relay itself recorded wins over
// the generic "lost" fallback: the peer was closed by our backpressure guard,
// not by the operator.
func (h *Handler) peerGone(sessionID string, p *peer) {
	if p.role == peerHost {
		h.hostGoneWith(sessionID, peerCloseReason(p, ""))
		return
	}
	h.agentGoneWith(sessionID, peerCloseReason(p, ""))
}

func writePeer(ctx context.Context, p *peer, f proto.Frame) error {
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return p.dispatch.SendControl(writeCtx, f)
}
