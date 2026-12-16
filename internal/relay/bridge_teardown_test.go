package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
)

// waitClosed waits for one peer to end. It reports the close reason when the
// relay delivered one; a peer whose transport aborts while its own write side
// is saturated ends without the frame, which still counts as closed.
func waitClosed(t *testing.T, p wsPair, timeout time.Duration) (reason string, closed bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		f, err := p.dispatch.ReadControl(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return "", false
			}
			return "", true
		}
		if f.Type != proto.FrameClose {
			// Other control frames can still be in flight (for example the
			// agent-pubkey frame during a handshake drop).
			continue
		}
		var cp closePayload
		if err := json.Unmarshal(f.JSON, &cp); err != nil {
			t.Fatalf("decode close frame: %v", err)
		}
		return cp.Reason, true
	}
}

// requirePeerClosed asserts that one peer's connection ended and, when the
// relay delivered a close frame, that it carries the expected reason. A
// saturated write side can abort the transport before the frame arrives; the
// session record is what has to be right in that case.
func requirePeerClosed(t *testing.T, round int, name string, p wsPair, want string) {
	t.Helper()
	reason, closed := waitClosed(t, p, 500*time.Millisecond)
	if !closed {
		t.Fatalf("round %d: %s connection stayed open after the session closed", round, name)
	}
	if reason != "" && reason != want {
		t.Fatalf("round %d: %s close reason = %q, want %q", round, name, reason, want)
	}
}

// waitSessionClosed waits for the store to record the session as closed. The
// close notification fans out asynchronously, so a peer's transport can end
// before the record lands; asserting on the record right after a peer ends
// races the fan-out.
func waitSessionClosed(t *testing.T, st *Store, sessionID string, round int) *Session {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess, ok := st.Get(sessionID); ok && sess.State == StateClosed {
			return sess
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("round %d: session did not close", round)
	return nil
}

// bridgedPair sets up a host and an agent over real WebSockets, consumes the
// agent-pubkey frame and leaves the bridge running.
func bridgedPair(t *testing.T) (rig *testRig, host, agent wsPair, reg registeredPayload) {
	t.Helper()
	rig = newTestRig(t)
	host, reg = rig.registerHost(t, wsHostPubkey)
	t.Cleanup(func() { _ = host.ws.CloseNow() })
	token := rig.approve(t, reg)
	agent, _ = rig.connectAgent(t, token)
	t.Cleanup(func() { _ = agent.ws.CloseNow() })
	if f := readFrame(t, host); f.Type != proto.FrameAgentPubkey {
		t.Fatalf("host got %q, want agent-pubkey", f.Type)
	}
	return rig, host, agent, reg
}

// bridgeRoundTrip proves bytes really crossed the bridge in both directions
// before a test drops a peer, so a teardown test is exercising a live tunnel
// rather than two idle connections.
func bridgeRoundTrip(t *testing.T, host, agent wsPair) {
	t.Helper()
	toAgent := []byte("host-to-agent bytes before the drop")
	writeFrame(t, host.fc, proto.Frame{Type: proto.FrameData, Binary: toAgent})
	if got := readStream(t, agent, len(toAgent)); !bytes.Equal(got, toAgent) {
		t.Fatalf("agent received %q, want %q", got, toAgent)
	}
	toHost := []byte("agent-to-host bytes before the drop")
	writeFrame(t, agent.fc, proto.Frame{Type: proto.FrameData, Binary: toHost})
	if got := readStream(t, host, len(toHost)); !bytes.Equal(got, toHost) {
		t.Fatalf("host received %q, want %q", got, toHost)
	}
}

// burst writes frames as fast as the connection accepts them and returns. It
// keeps the bridge mid-copy at the drop without approaching the relay's
// stream byte budget, so the relay's own backpressure guard cannot close the
// surviving peer before the drop does.
func burst(t *testing.T, p wsPair, frames int) {
	t.Helper()
	payload := make([]byte, 16*1024)
	for i := 0; i < frames; i++ {
		// The connection's own lifetime governs the write: a cancelled write
		// makes coder/websocket tear the peer down locally, and the surviving
		// peer's teardown is exactly what these tests watch.
		if err := p.fc.WriteFrame(context.Background(), proto.Frame{Type: proto.FrameData, Binary: payload}); err != nil {
			return
		}
	}
}

// drain reads the peer's stream until it ends so relay writes do not pile up
// in the client-side dispatch queue.
func drain(p wsPair) {
	go func() {
		buf := make([]byte, 32*1024)
		for {
			if _, err := p.dispatch.Stream().Read(buf); err != nil {
				return
			}
		}
	}()
}

// drop kills a peer the way a crashed process looks: the transport is closed
// without a close handshake and without waiting for the peer. It returns as
// soon as the transport is down instead of waiting for the dispatch: the
// caller writes a few frames right after, and the bridge has to meet the dead
// destination before the relay's own close handling settles.
func drop(p wsPair) {
	_ = p.ws.CloseNow()
}

// TestAgentDropMidBridgeClosesHost reproduces the teardown race. The agent
// vanishes while host bytes are still in flight, so the host->agent copy ends
// on a failed write at the same moment the agent->host copy ends on the dead
// reader. Whichever copy reports first, the host must still be closed, and
// the session must record the side that actually dropped (agent-lost).
//
// The race depends on scheduling, so the scenario runs several rounds; every
// round has to reach the same outcome.
func TestAgentDropMidBridgeClosesHost(t *testing.T) {
	const rounds = 10
	for round := 0; round < rounds; round++ {
		rig, host, agent, reg := bridgedPair(t)
		bridgeRoundTrip(t, host, agent)
		drain(agent)
		burst(t, host, 8)
		drop(agent)
		// Frames after the drop are what make the bridge hit the dead
		// destination: with only pre-drop bytes the copy drains before the
		// drop lands and both copies simply end on the dead reader. The total
		// stays far below the stream byte budget so the relay's backpressure
		// guard cannot take over the close.
		burst(t, host, 4)

		requirePeerClosed(t, round, "host", host, "agent-lost")
		if sess := waitSessionClosed(t, rig.store, reg.SessionID, round); sess.CloseReason != "agent-lost" {
			t.Fatalf("round %d: session state=%q reason=%q, want closed/agent-lost", round, sess.State, sess.CloseReason)
		}
	}
}

// TestHostDropMidBridgeClosesAgent is the mirror case: the host vanishes
// while agent bytes are in flight, and the agent must be closed with
// host-lost even though the agent->host copy trips over the dead writer
// first.
func TestHostDropMidBridgeClosesAgent(t *testing.T) {
	const rounds = 10
	for round := 0; round < rounds; round++ {
		rig, host, agent, reg := bridgedPair(t)
		bridgeRoundTrip(t, host, agent)
		drain(host)
		burst(t, agent, 8)
		drop(host)
		burst(t, agent, 4) // see TestAgentDropMidBridgeClosesHost

		requirePeerClosed(t, round, "agent", agent, "host-lost")
		if sess := waitSessionClosed(t, rig.store, reg.SessionID, round); sess.CloseReason != "host-lost" {
			t.Fatalf("round %d: session state=%q reason=%q, want closed/host-lost", round, sess.State, sess.CloseReason)
		}
	}
}

// TestSimultaneousDropKeepsTeardownIdempotent drops both peers at once. The
// session must close exactly once with one of the two real reasons, and the
// interrupted command must be recorded as unknown exactly once.
func TestSimultaneousDropKeepsTeardownIdempotent(t *testing.T) {
	rig, host, agent, reg := bridgedPair(t)
	bridgeRoundTrip(t, host, agent)

	writeJSON(t, host.fc, proto.FrameCmd, auditPayload{Phase: "start", ID: 42, Text: "sleep 60"})
	if f := readFrame(t, host); f.Type != proto.FrameAck {
		t.Fatalf("host got %q, want ack", f.Type)
	}

	drop(host)
	drop(agent)

	sess := waitSessionClosed(t, rig.store, reg.SessionID, 0)
	if sess.CloseReason != "host-lost" && sess.CloseReason != "agent-lost" {
		t.Fatalf("session close reason = %q, want host-lost or agent-lost", sess.CloseReason)
	}

	// Give a duplicate teardown a chance to double-record before asserting.
	time.Sleep(100 * time.Millisecond)
	if ids := rig.audit.unknownIDs(); len(ids) != 1 || ids[0] != 42 {
		t.Fatalf("unknown command ids = %v, want exactly [42]", ids)
	}
}

// TestStoreCloseClosesBothPeers proves the close subscriber reaches both
// peers for reasons the bridge never produces, such as the session TTL.
func TestStoreCloseClosesBothPeers(t *testing.T) {
	rig, host, agent, reg := bridgedPair(t)
	bridgeRoundTrip(t, host, agent)

	if err := rig.store.Close(reg.SessionID, "ttl"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for name, p := range map[string]wsPair{"host": host, "agent": agent} {
		reason, closed := waitClosed(t, p, 2*time.Second)
		if !closed {
			t.Fatalf("%s connection stayed open after the session closed", name)
		}
		if reason != "ttl" {
			t.Fatalf("%s close reason = %q, want ttl", name, reason)
		}
	}
	rig.handler.mu.Lock()
	left := len(rig.handler.peers)
	rig.handler.mu.Unlock()
	if left != 0 {
		t.Fatalf("handler kept %d peer entries after the session closed", left)
	}
}

// TestAgentDropDuringHandshakeClosesHost covers the window the discovery
// report came from: the agent authenticates and then vanishes while the relay
// is still wiring the bridge. The agent-pubkey frame proves the token was
// consumed, so the drop lands with the session active but the bridge barely
// started. The host has to be closed with agent-lost on every round.
func TestAgentDropDuringHandshakeClosesHost(t *testing.T) {
	const rounds = 5
	for round := 0; round < rounds; round++ {
		rig := newTestRig(t)
		host, reg := rig.registerHost(t, wsHostPubkey)
		t.Cleanup(func() { _ = host.ws.CloseNow() })
		token := rig.approve(t, reg)

		agent := dialWS(t, wsURL(rig.srv, "/ws/agent"))
		writeJSON(t, agent.fc, proto.FrameAgentHello, map[string]string{"token": token, "pubkey": wsAgentPubkey})
		if f := readFrame(t, host); f.Type != proto.FrameAgentPubkey {
			t.Fatalf("round %d: host got %q, want agent-pubkey", round, f.Type)
		}
		drop(agent)

		requirePeerClosed(t, round, "host", host, "agent-lost")
		if sess := waitSessionClosed(t, rig.store, reg.SessionID, round); sess.CloseReason != "agent-lost" {
			t.Fatalf("round %d: session state=%q reason=%q, want closed/agent-lost", round, sess.State, sess.CloseReason)
		}
	}
}

// stalledAgent authenticates, reads the ready frame and then stops reading.
// A real agent's SSH layer drains the relay until its channel window fills;
// this transport-level stall removes even that absorption so the relay's own
// stream queue is the only place the burst can wait.
func stalledAgent(t *testing.T, rig *testRig, token string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL(rig.srv, "/ws/agent"), nil)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	fc := proto.NewFrameConn(ws)
	raw, _ := json.Marshal(map[string]string{"token": token, "pubkey": wsAgentPubkey})
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAgentHello, JSON: raw}); err != nil {
		t.Fatalf("send agent-hello: %v", err)
	}
	if _, _, err := ws.Read(ctx); err != nil {
		t.Fatalf("read ready: %v", err)
	}
	return ws
}

// TestBridgeAbsorbsBurstWhenAgentStopsReading pins the relay stream queue
// through the real bridge: the host pushes batches while the agent's
// transport stops draining. A frame-counted queue (the old 32) closes the
// session here even though the byte budget is far from full; the byte-bounded
// queue absorbs the whole burst.
func TestBridgeAbsorbsBurstWhenAgentStopsReading(t *testing.T) {
	rig := newTestRig(t)
	host, reg := rig.registerHost(t, wsHostPubkey)
	t.Cleanup(func() { _ = host.ws.CloseNow() })
	token := rig.approve(t, reg)
	agent := stalledAgent(t, rig, token)
	t.Cleanup(func() { _ = agent.CloseNow() })
	if f := readFrame(t, host); f.Type != proto.FrameAgentPubkey {
		t.Fatalf("host got %q, want agent-pubkey", f.Type)
	}

	payload := make([]byte, 32<<10)
	for i := 0; i < 120; i++ { // ~3.9 MiB, just under the 4 MiB budget
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := host.fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameData, Binary: payload})
		cancel()
		if err != nil {
			break
		}
	}
	time.Sleep(500 * time.Millisecond)
	if sess, ok := rig.store.Get(reg.SessionID); !ok || sess.State == StateClosed {
		t.Fatalf("session closed although the burst fits the byte budget (state=%q reason=%q)", sess.State, sess.CloseReason)
	}
}
