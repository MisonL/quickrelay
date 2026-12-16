package relay

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// waitClosed waits for one peer to end. It reports the close reason when the
// relay delivered one; a peer whose transport aborts while its own write side
// is saturated ends without the frame, which still counts as closed.
func waitClosed(t *testing.T, p wsPair, timeout time.Duration) (reason string, closed bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	f, err := p.dispatch.ReadControl(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", false
		}
		return "", true
	}
	if f.Type != proto.FrameClose {
		t.Fatalf("peer got %q, want a close frame", f.Type)
	}
	var cp closePayload
	if err := json.Unmarshal(f.JSON, &cp); err != nil {
		t.Fatalf("decode close frame: %v", err)
	}
	return cp.Reason, true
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

// flood starts a goroutine that pushes fixed-size binary frames into the
// given peer for as long as the returned stop channel is open.
func flood(p wsPair, size int) (stop func()) {
	stopCh := make(chan struct{})
	payload := make([]byte, size)
	go func() {
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			// A bounded write context keeps the flood from outliving the
			// test when the peer disappears mid-flight.
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			err := p.fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameData, Binary: payload})
			cancel()
			if err != nil {
				return
			}
		}
	}()
	return func() { close(stopCh) }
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
// without a close handshake and without waiting for the peer.
func drop(p wsPair) {
	_ = p.ws.CloseNow()
	_ = p.dispatch.Close()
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
		stop := flood(host, 16*1024)
		drain(agent)
		time.Sleep(5 * time.Millisecond) // let the host->agent copy reach a write

		drop(agent)
		stop()

		requirePeerClosed(t, round, "host", host, "agent-lost")
		sess, ok := rig.store.Get(reg.SessionID)
		if !ok || sess.State != StateClosed || sess.CloseReason != "agent-lost" {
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
		stop := flood(agent, 16*1024)
		drain(host)
		time.Sleep(5 * time.Millisecond)

		drop(host)
		stop()

		requirePeerClosed(t, round, "agent", agent, "host-lost")
		sess, ok := rig.store.Get(reg.SessionID)
		if !ok || sess.State != StateClosed || sess.CloseReason != "host-lost" {
			t.Fatalf("round %d: session state=%q reason=%q, want closed/host-lost", round, sess.State, sess.CloseReason)
		}
	}
}

// TestSimultaneousDropKeepsTeardownIdempotent drops both peers at once. The
// session must close exactly once with one of the two real reasons, and the
// interrupted command must be recorded as unknown exactly once.
func TestSimultaneousDropKeepsTeardownIdempotent(t *testing.T) {
	rig, host, agent, reg := bridgedPair(t)

	writeJSON(t, host.fc, proto.FrameCmd, cmdAuditPayload{Phase: "start", ID: 42, Text: "sleep 60"})
	if f := readFrame(t, host); f.Type != proto.FrameAck {
		t.Fatalf("host got %q, want ack", f.Type)
	}

	drop(host)
	drop(agent)

	deadline := time.Now().Add(2 * time.Second)
	var sess *Session
	for time.Now().Before(deadline) {
		if s, ok := rig.store.Get(reg.SessionID); ok && s.State == StateClosed {
			sess = s
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("session did not close after both peers dropped")
	}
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
