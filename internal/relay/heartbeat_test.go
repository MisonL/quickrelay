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
	t.Cleanup(func() { _ = p.dispatch.Close() })

	if err := pingPeer(context.Background(), p, 30*time.Millisecond); err == nil {
		t.Fatal("pingPeer without a pong returned nil, want a timeout")
	}
}

// TestHeartbeatClosesPeerWithoutPong drives the heartbeat loop: a peer that
// never answers is closed with heartbeat-timeout.
func TestHeartbeatClosesPeerWithoutPong(t *testing.T) {
	conn := newHeartbeatConn()
	p := newPeer("sess", peerHost, conn, proto.NewDispatch(conn))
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
	t.Fatalf("peer was not closed with heartbeat-timeout (frames: %v)", conn.written())
}

// TestHeartbeatClosesPeerOnPingWriteFailure covers the write-failure path:
// when the ping cannot be written the peer is closed instead of retried
// forever.
func TestHeartbeatClosesPeerOnPingWriteFailure(t *testing.T) {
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
		t.Fatal("peer stayed open after the ping write failed")
	}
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
// Dispatch-backed host answers the relay's pings automatically (the protocol
// layer reply), so the session survives several heartbeat rounds.
func TestHeartbeatPingPongKeepsHostSessionAlive(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 100*time.Millisecond)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()

	// Let several heartbeat rounds pass. The Dispatch-backed client answers
	// every ping on its own; the session must stay open.
	time.Sleep(120 * time.Millisecond)
	if sess, ok := rig.store.Get(reg.SessionID); !ok || sess.State == StateClosed {
		t.Fatalf("session closed although the host answered pings: state=%q reason=%q", sess.State, sess.CloseReason)
	}
}

// TestHeartbeatWithoutPongClosesHost pins the timeout path through the real
// handler: a host that never answers a ping is closed with heartbeat-timeout.
func TestHeartbeatWithoutPongClosesHost(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 40*time.Millisecond)
	host := dialRawWS(t, wsURL(rig.srv, "/ws/host"))
	hello, _ := json.Marshal(helloPayload{
		Hostname: "PC-TEST", OS: "windows", Arch: "amd64", Version: "test", HostPubkey: wsHostPubkey,
	})
	host.write(t, proto.Frame{Type: proto.FrameHello, JSON: hello})
	if f := host.next(t, 2*time.Second); f.Type != proto.FrameRegistered {
		t.Fatalf("host got %q, want registered", f.Type)
	}

	deadline := time.Now().Add(2 * time.Second)
	sawPing := false
	for time.Now().Before(deadline) {
		f := host.next(t, time.Second)
		switch f.Type {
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
			return
		}
	}
	t.Fatal("host was not closed after missing heartbeat replies")
}

// TestHeartbeatWithoutPongClosesAgent is the agent side of the same timeout:
// the host answers its pings, the agent does not, and the agent is closed
// with heartbeat-timeout.
func TestHeartbeatWithoutPongClosesAgent(t *testing.T) {
	rig := newHeartbeatRig(t, 10*time.Millisecond, 40*time.Millisecond)
	host, reg := rig.registerHost(t, wsHostPubkey)
	defer host.close()
	token := rig.approve(t, reg)

	agent := dialRawWS(t, wsURL(rig.srv, "/ws/agent"))
	hello, _ := json.Marshal(map[string]string{"token": token, "pubkey": wsAgentPubkey})
	agent.write(t, proto.Frame{Type: proto.FrameAgentHello, JSON: hello})
	if f := agent.next(t, 2*time.Second); f.Type != proto.FrameReady {
		t.Fatalf("agent got %q, want ready", f.Type)
	}
	// Consume the host's agent-pubkey frame so the test does not leave it
	// queued; the host client answers pings through its Dispatch.
	_ = readFrame(t, host)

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
			return
		}
	}
	t.Fatal("agent was not closed after missing heartbeat replies")
}
