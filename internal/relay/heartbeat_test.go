package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
)

// heartbeatConn is a FrameConn double for heartbeat tests: inbound frames are
// fed from a channel into a real Dispatch, outbound frames are recorded, and
// failWrites makes every write fail like a dead socket.
type heartbeatConn struct {
	in         chan proto.Frame
	closed     chan struct{}
	once       sync.Once
	mu         sync.Mutex
	frames     []proto.Frame
	failWrites atomic.Bool
	// onWrite, when set, observes every written frame, so a test can answer
	// an outbound ping like a real peer would.
	onWrite func(proto.Frame)
}

func newHeartbeatConn() *heartbeatConn {
	return &heartbeatConn{in: make(chan proto.Frame, 16), closed: make(chan struct{})}
}

func (c *heartbeatConn) ReadFrame(ctx context.Context) (proto.Frame, error) {
	select {
	case f := <-c.in:
		return f, nil
	case <-c.closed:
		return proto.Frame{}, io.EOF
	case <-ctx.Done():
		return proto.Frame{}, ctx.Err()
	}
}

func (c *heartbeatConn) WriteFrame(_ context.Context, f proto.Frame) error {
	if c.failWrites.Load() {
		return errors.New("write failed")
	}
	c.mu.Lock()
	c.frames = append(c.frames, f)
	hook := c.onWrite
	c.mu.Unlock()
	if hook != nil {
		hook(f)
	}
	return nil
}

func (c *heartbeatConn) Close(string) error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *heartbeatConn) written() []proto.Frame {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]proto.Frame(nil), c.frames...)
}

// newHeartbeatRig is newTestRig with explicit heartbeat timings, so tests can
// exercise several heartbeat rounds without waiting 30 seconds each.
func newHeartbeatRig(t *testing.T, interval, timeout time.Duration) *testRig {
	t.Helper()
	st := NewStore(Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		ExternalURL:   "https://relay.example.test",
		RegisterBurst: 100,
	})
	audit := &fakeAudit{}
	handler, mux := newHandler(st, HandlerConfig{
		Audit:             audit,
		HeartbeatInterval: interval,
		HeartbeatTimeout:  timeout,
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return &testRig{store: st, srv: srv, audit: audit, handler: handler, maxAuth: DefaultAuthBurst}
}

// TestPingPeerWaitsForPong covers the relay side of the heartbeat protocol:
// pingPeer writes a ping and returns nil only after the peer's pong arrives.
func TestPingPeerWaitsForPong(t *testing.T) {
	conn := newHeartbeatConn()
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	p.requiresPong = true
	t.Cleanup(func() { _ = p.dispatch.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Act like the peer: answer every ping the relay writes with an inbound
	// pong, and record the pong when the handler loop would see it.
	conn.onWrite = func(f proto.Frame) {
		if f.Type == proto.FramePing {
			select {
			case conn.in <- proto.Frame{Type: proto.FramePong}:
			default:
			}
		}
	}
	go func() {
		for {
			f, err := p.dispatch.ReadControl(ctx)
			if err != nil {
				return
			}
			if f.Type == proto.FramePong {
				p.notePong()
			}
		}
	}()

	if err := pingPeer(ctx, p, time.Second); err != nil {
		t.Fatalf("pingPeer with a pong reply = %v, want nil", err)
	}
	frames := conn.written()
	if len(frames) == 0 || frames[0].Type != proto.FramePing {
		t.Fatalf("written frames = %v, want a ping first", frames)
	}
}

// TestPingPeerTimesOutWithoutPong covers the half-dead connection the
// heartbeat exists for: the ping is written but no pong ever arrives, so
// pingPeer reports a timeout instead of treating the write as liveness.
func TestPingPeerTimesOutWithoutPong(t *testing.T) {
	conn := newHeartbeatConn()
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	p.requiresPong = true
	t.Cleanup(func() { _ = p.dispatch.Close() })

	if err := pingPeer(context.Background(), p, 30*time.Millisecond); err == nil {
		t.Fatal("pingPeer without a pong returned nil, want a timeout")
	}
}

// TestHeartbeatClosesPeerWithoutPong drives the heartbeat loop: a peer that
// declared the pong capability and never answers is closed with
// heartbeat-timeout.
func TestHeartbeatClosesPeerWithoutPong(t *testing.T) {
	conn := newHeartbeatConn()
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	p.requiresPong = true
	t.Cleanup(func() { _ = p.dispatch.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go heartbeat(ctx, p, 10*time.Millisecond, 30*time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, f := range conn.written() {
			if f.Type != proto.FrameClose {
				continue
			}
			var cp closePayload
			if err := json.Unmarshal(f.JSON, &cp); err != nil {
				t.Fatalf("decode close frame: %v", err)
			}
			if cp.Reason == "heartbeat-timeout" {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	// conn.written() holds heartbeat ping/close frames; proto.Frame's JSON is a
	// json.RawMessage, so %v prints byte values, and the registered payload
	// (the only frame carrying the pairing code) is never among them.
	t.Fatalf("peer was not closed with heartbeat-timeout (frames: %v)", conn.written())
}

// TestHeartbeatClosesPeerOnPingWriteFailure covers the write-failure path:
// when the ping cannot be written the peer is closed instead of retried
// forever, and the close reason is heartbeat-timeout so the session record and
// the other side can tell a dead connection from an ordinary drop.
func TestHeartbeatClosesPeerOnPingWriteFailure(t *testing.T) {
	conn := newHeartbeatConn()
	conn.failWrites.Store(true)
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	p.requiresPong = true
	t.Cleanup(func() { _ = p.dispatch.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go heartbeat(ctx, p, 10*time.Millisecond, 30*time.Millisecond)

	select {
	case <-p.dispatch.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("peer stayed open after the ping write failed")
	}
	waitPeerReason(t, p, "heartbeat-timeout")
}

// TestHeartbeatLegacyPeerWriteSuccessIsAlive covers the compatibility path:
// a peer whose hello did not declare the pong capability keeps the old
// liveness rule, so a successful ping write keeps the session open even though
// the peer never answers.
func TestHeartbeatLegacyPeerWriteSuccessIsAlive(t *testing.T) {
	conn := newHeartbeatConn()
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	go heartbeat(ctx, p, 10*time.Millisecond, 30*time.Millisecond)
	time.Sleep(120 * time.Millisecond)
	cancel()

	select {
	case <-p.dispatch.Done():
		t.Fatalf("legacy peer was closed without a write failure (reason %q)", peerCloseReason(p, ""))
	default:
	}
	pings := 0
	for _, f := range conn.written() {
		if f.Type == proto.FramePing {
			pings++
		}
		if f.Type == proto.FrameClose {
			t.Fatalf("legacy peer got a close frame: %+v", f)
		}
	}
	if pings < 2 {
		t.Fatalf("relay sent %d pings to the legacy peer, want at least 2", pings)
	}
}

// TestHeartbeatClosesLegacyPeerOnPingWriteFailure pins the other half of the
// compatibility rule: a legacy peer still closes when the ping cannot be
// written.
func TestHeartbeatClosesLegacyPeerOnPingWriteFailure(t *testing.T) {
	conn := newHeartbeatConn()
	conn.failWrites.Store(true)
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go heartbeat(ctx, p, 10*time.Millisecond, 30*time.Millisecond)

	select {
	case <-p.dispatch.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("legacy peer stayed open after the ping write failed")
	}
	waitPeerReason(t, p, "heartbeat-timeout")
}

// waitPeerReason waits until peerCloseReason reports want for p.
func waitPeerReason(t *testing.T, p *peer, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := peerCloseReason(p, "fallback"); got == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("peerCloseReason = %q, want %q", peerCloseReason(p, "fallback"), want)
}

// rawWS is a WebSocket client without a Dispatch: it lets a test observe the
// relay's pings and choose whether to answer them, which a Dispatch client
// cannot do because it replies automatically.
type rawWS struct {
	ws     *websocket.Conn
	fc     proto.FrameConn
	frames chan proto.Frame
}

func dialRawWS(t *testing.T, url string) *rawWS {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	r := &rawWS{ws: ws, fc: proto.NewFrameConn(ws), frames: make(chan proto.Frame, 16)}
	go func() {
		defer close(r.frames)
		for {
			f, err := r.fc.ReadFrame(context.Background())
			if err != nil {
				return
			}
			r.frames <- f
		}
	}()
	t.Cleanup(func() { _ = ws.Close(websocket.StatusNormalClosure, "") })
	return r
}

func (r *rawWS) next(t *testing.T, timeout time.Duration) proto.Frame {
	t.Helper()
	select {
	case f, ok := <-r.frames:
		if !ok {
			t.Fatal("connection closed before the expected frame")
		}
		return f
	case <-time.After(timeout):
		t.Fatal("timed out waiting for a frame")
		return proto.Frame{}
	}
}

func (r *rawWS) write(t *testing.T, f proto.Frame) {
	t.Helper()
	if err := r.fc.WriteFrame(context.Background(), f); err != nil {
		t.Fatalf("write %s: %v", f.Type, err)
	}
}

// TestHeartbeatPingPongKeepsHostSessionAlive is the end-to-end heartbeat: a
// Dispatch-backed host declares the pong capability and answers the relay's
// pings automatically (the protocol layer reply), so the session survives
// several heartbeat rounds. The wait is well past one interval plus timeout so
// a peer that stopped answering would reliably be closed first.
func TestHeartbeatPingPongKeepsHostSessionAlive(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 100*time.Millisecond)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()

	// Let several heartbeat rounds pass. The Dispatch-backed client answers
	// every ping on its own; the session must stay open.
	time.Sleep(300 * time.Millisecond)
	if sess, ok := rig.store.Get(reg.SessionID); !ok || sess.State == StateClosed {
		t.Fatalf("session closed although the host answered pings: state=%q reason=%q", sess.State, sess.CloseReason)
	}
}

// TestHeartbeatWithoutPongClosesHost pins the timeout path through the real
// handler: a host that declared the pong capability and never answers is
// closed with heartbeat-timeout, the session record carries the same reason,
// and the other side (agent) receives it on the wire.
func TestHeartbeatWithoutPongClosesHost(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 40*time.Millisecond)
	host := dialRawWS(t, wsURL(rig.srv, "/ws/host"))
	hello, _ := json.Marshal(helloPayload{
		Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: wsHostPubkey,
		Capabilities: []string{proto.CapabilityPong},
	})
	host.write(t, proto.Frame{Type: proto.FrameHello, JSON: hello})
	regFrame := host.next(t, 2*time.Second)
	if regFrame.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want registered", regFrame.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(regFrame.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	token := rig.approve(t, reg)
	// The Dispatch-backed agent answers pings, so only the host times out.
	agent, _ := rig.connectAgent(t, token)
	defer agent.close()

	deadline := time.Now().Add(2 * time.Second)
	sawPing := false
	for time.Now().Before(deadline) {
		f := host.next(t, time.Second)
		switch f.Type {
		case proto.FrameAgentPubkey:
		case proto.FramePing:
			sawPing = true
			// Never answer it.
		case proto.FrameClose:
			if !sawPing {
				t.Fatal("host was closed before any ping was sent")
			}
			var cp closePayload
			if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "heartbeat-timeout" {
				t.Fatalf("close reason = %q, want heartbeat-timeout (err %v)", cp.Reason, err)
			}
			waitClosedWithReason(t, rig, reg.SessionID, "heartbeat-timeout")
			f := waitControlType(t, agent, proto.FrameClose, 2*time.Second)
			var acp closePayload
			if err := json.Unmarshal(f.JSON, &acp); err != nil || acp.Reason != "heartbeat-timeout" {
				t.Fatalf("agent close reason = %q, want heartbeat-timeout (err %v)", acp.Reason, err)
			}
			return
		}
	}
	t.Fatal("host was not closed after missing heartbeat replies")
}

// TestHeartbeatWithoutPongClosesAgent is the agent side of the same timeout:
// the host answers its pings, the agent declared pong but does not answer, and
// the agent is closed with heartbeat-timeout; the session record and the other
// side's wire close carry the same reason.
func TestHeartbeatWithoutPongClosesAgent(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 40*time.Millisecond)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)

	agent := dialRawWS(t, wsURL(rig.srv, "/ws/agent"))
	hello, _ := json.Marshal(struct {
		Token        string   `json:"token"`
		Pubkey       string   `json:"pubkey"`
		Capabilities []string `json:"capabilities,omitempty"`
	}{Token: token, Pubkey: wsAgentPubkey, Capabilities: []string{proto.CapabilityPong}})
	agent.write(t, proto.Frame{Type: proto.FrameAgentHello, JSON: hello})
	if f := agent.next(t, 2*time.Second); f.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want ready", f.Type)
	}
	// Consume the host's agent-pubkey frame (skipping pings) so the test does
	// not leave it queued; the host client answers pings through its Dispatch.
	_ = waitControlType(t, host, proto.FrameAgentPubkey, 2*time.Second)

	deadline := time.Now().Add(2 * time.Second)
	sawPing := false
	for time.Now().Before(deadline) {
		f := agent.next(t, time.Second)
		switch f.Type {
		case proto.FramePing:
			sawPing = true
		case proto.FrameClose:
			if !sawPing {
				t.Fatal("agent was closed before any ping was sent")
			}
			var cp closePayload
			if err := json.Unmarshal(f.JSON, &cp); err != nil || cp.Reason != "heartbeat-timeout" {
				t.Fatalf("close reason = %q, want heartbeat-timeout (err %v)", cp.Reason, err)
			}
			waitClosedWithReason(t, rig, reg.SessionID, "heartbeat-timeout")
			hostClose := waitControlType(t, host, proto.FrameClose, 2*time.Second)
			var hcp closePayload
			if err := json.Unmarshal(hostClose.JSON, &hcp); err != nil || hcp.Reason != "heartbeat-timeout" {
				t.Fatalf("host close reason = %q, want heartbeat-timeout (err %v)", hcp.Reason, err)
			}
			return
		}
	}
	t.Fatal("agent was not closed after missing heartbeat replies")
}

// TestHeartbeatLegacyHostIgnoringPingStaysAlive pins the compatibility path
// through the real handler: a host whose hello has no pong capability is an
// older client; the relay must keep it alive on ping-write success even though
// it never answers pings.
func TestHeartbeatLegacyHostIgnoringPingStaysAlive(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 30*time.Millisecond)
	host := dialRawWS(t, wsURL(rig.srv, "/ws/host"))
	hello, _ := json.Marshal(helloPayload{
		Hostname: "PC-OLD", OS: "windows", Arch: "amd64", Version: "old", HostPubkey: wsHostPubkey,
	})
	host.write(t, proto.Frame{Type: proto.FrameHello, JSON: hello})
	regFrame := host.next(t, 2*time.Second)
	if regFrame.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want registered", regFrame.Type)
	}
	var reg registeredPayload
	if err := json.Unmarshal(regFrame.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}

	pings := 0
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case f, ok := <-host.frames:
			if !ok {
				t.Fatal("legacy host connection closed")
			}
			switch f.Type {
			case proto.FramePing:
				pings++
			case proto.FrameClose:
				var cp closePayload
				_ = json.Unmarshal(f.JSON, &cp)
				t.Fatalf("legacy host was closed with %q; peers without the pong capability must keep the write-success rule", cp.Reason)
			}
		case <-time.After(5 * time.Millisecond):
		}
	}
	if pings < 2 {
		t.Fatalf("relay sent %d pings to the legacy host, want at least 2", pings)
	}
	if sess, ok := rig.store.Get(reg.SessionID); !ok || sess.State == StateClosed {
		t.Fatalf("legacy host session closed: state=%q reason=%q", sess.State, sess.CloseReason)
	}
}

// TestHeartbeatLegacyAgentIgnoringPingStaysAlive is the agent side of the
// compatibility rule: an old agent that never declared pong and never answers
// pings stays alive while the ping write succeeds.
func TestHeartbeatLegacyAgentIgnoringPingStaysAlive(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 30*time.Millisecond)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)

	agent := dialRawWS(t, wsURL(rig.srv, "/ws/agent"))
	hello, _ := json.Marshal(map[string]string{"token": token, "pubkey": wsAgentPubkey})
	agent.write(t, proto.Frame{Type: proto.FrameAgentHello, JSON: hello})
	if f := agent.next(t, 2*time.Second); f.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want ready", f.Type)
	}

	pings := 0
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case f, ok := <-agent.frames:
			if !ok {
				t.Fatal("legacy agent connection closed")
			}
			switch f.Type {
			case proto.FramePing:
				pings++
			case proto.FrameClose:
				var cp closePayload
				_ = json.Unmarshal(f.JSON, &cp)
				t.Fatalf("legacy agent was closed with %q; peers without the pong capability must keep the write-success rule", cp.Reason)
			}
		case <-time.After(5 * time.Millisecond):
		}
	}
	if pings < 2 {
		t.Fatalf("relay sent %d pings to the legacy agent, want at least 2", pings)
	}
	if sess, ok := rig.store.Get(reg.SessionID); !ok || sess.State == StateClosed {
		t.Fatalf("legacy agent session closed: state=%q reason=%q", sess.State, sess.CloseReason)
	}
}

// waitClosedWithReason polls the store until the session is closed and checks
// its recorded close reason.
func waitClosedWithReason(t *testing.T, rig *testRig, id, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess, ok := rig.store.Get(id)
		if ok && sess.State == StateClosed {
			if sess.CloseReason != want {
				t.Fatalf("session close reason = %q, want %q", sess.CloseReason, want)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	sess, _ := rig.store.Get(id)
	t.Fatalf("session not closed with %q: state=%q reason=%q", want, sess.State, sess.CloseReason)
}

// waitControlType reads control frames from a Dispatch-backed test peer until
// typ arrives, skipping heartbeat pings and other frames.
func waitControlType(t *testing.T, p wsPair, typ string, timeout time.Duration) proto.Frame {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		f, err := p.dispatch.ReadControl(ctx)
		cancel()
		if err != nil {
			t.Fatalf("ReadControl waiting for %s: %v", typ, err)
		}
		if f.Type == typ {
			return f
		}
	}
}

// TestPeerCloseReasonWriteFailedDuringPing covers the race where Dispatch
// records write-failed and wakes the handler loop before the heartbeat loop
// can mark the peer: an in-flight ping write still maps to heartbeat-timeout,
// while a write failure outside a ping keeps the ordinary fallback.
func TestPeerCloseReasonWriteFailedDuringPing(t *testing.T) {
	conn := newHeartbeatConn()
	conn.failWrites.Store(true)
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })

	p.sendingPing.Store(true)
	_ = p.dispatch.SendControlSync(context.Background(), proto.Frame{Type: proto.FramePing})
	// Bounded wait (item 202): Done is closed by the dispatch write loop
	// reacting to the failed write. Without a grace here, a regression that
	// never ends the session would hang the relay package until the go-test
	// global timeout instead of failing this case.
	select {
	case <-p.dispatch.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("dispatch never closed after the failed ping write")
	}
	if got := p.dispatch.Reason(); got != "write-failed" {
		t.Fatalf("dispatch reason = %q, want write-failed", got)
	}
	if got := peerCloseReason(p, "host-lost"); got != "heartbeat-timeout" {
		t.Fatalf("peerCloseReason during ping write failure = %q, want heartbeat-timeout", got)
	}
	p.sendingPing.Store(false)
	if got := peerCloseReason(p, "host-lost"); got != "host-lost" {
		t.Fatalf("peerCloseReason for non-heartbeat write failure = %q, want host-lost", got)
	}
}

// TestPeerCloseReasonControlSendOverflowDuringPing covers the race where a
// ping enqueue hits a full control send queue: Dispatch finishes the session
// as control-send-overflow and pingPeer also sets heartbeatFailed on the same
// error. The overflow is the real cause and must not be reported as
// heartbeat-timeout.
func TestPeerCloseReasonControlSendOverflowDuringPing(t *testing.T) {
	conn := newHeartbeatConn()
	started := make(chan struct{})
	block := make(chan struct{})
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(block) }) }
	conn.onWrite = func(proto.Frame) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-block
	}
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })
	t.Cleanup(unblock)

	if err := p.dispatch.SendControl(context.Background(), proto.Frame{Type: proto.FramePing}); err != nil {
		t.Fatalf("first ping enqueue: %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("writer never started")
	}

	var overflow error
	for i := 0; i < proto.DefaultControlSendQueue+4; i++ {
		if err := p.dispatch.SendControl(context.Background(), proto.Frame{Type: proto.FramePing}); err != nil {
			overflow = err
			break
		}
	}
	unblock()
	if overflow == nil {
		t.Fatal("control send queue did not overflow")
	}
	if got := p.dispatch.Reason(); got != proto.CloseReasonControlSendOverflow {
		t.Fatalf("dispatch reason = %q, want %q", got, proto.CloseReasonControlSendOverflow)
	}
	p.heartbeatFailed.Store(true)
	if got := peerCloseReason(p, "host-lost"); got != proto.CloseReasonControlSendOverflow {
		t.Fatalf("peerCloseReason with heartbeatFailed = %q, want %q", got, proto.CloseReasonControlSendOverflow)
	}
}
