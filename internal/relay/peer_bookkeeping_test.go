package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// stubFrameConn is a FrameConn without a network. Reads block until the
// connection closes and every frame written is recorded, so tests can assert
// what the relay actually put on the wire.
type stubFrameConn struct {
	mu         sync.Mutex
	frames     []proto.Frame
	closed     chan struct{}
	once       sync.Once
	writeDelay time.Duration
	// closeBarrier, when set, makes close-frame writes wait until every
	// connection sharing the barrier is writing at the same time.
	closeBarrier *closeWriteBarrier
}

// closeWriteBarrier makes close-frame writes rendezvous: each write blocks
// until want connections are inside WriteFrame together. A teardown that
// closes its peers one after the other never releases the first write, so the
// test fails on a missing close frame instead of on a stopwatch reading that a
// loaded machine can bend either way.
type closeWriteBarrier struct {
	mu    sync.Mutex
	want  int
	count int
	once  sync.Once
	ready chan struct{}
}

func newCloseWriteBarrier(want int) *closeWriteBarrier {
	return &closeWriteBarrier{want: want, ready: make(chan struct{})}
}

// arrive records one writer at the barrier and blocks until all want writers
// have arrived or ctx ends.
func (b *closeWriteBarrier) arrive(ctx context.Context) error {
	b.mu.Lock()
	b.count++
	if b.count >= b.want {
		b.once.Do(func() { close(b.ready) })
	}
	b.mu.Unlock()
	select {
	case <-b.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newStubFrameConn() *stubFrameConn {
	return &stubFrameConn{closed: make(chan struct{})}
}

func (c *stubFrameConn) ReadFrame(ctx context.Context) (proto.Frame, error) {
	select {
	case <-c.closed:
		return proto.Frame{}, io.EOF
	case <-ctx.Done():
		return proto.Frame{}, ctx.Err()
	}
}

func (c *stubFrameConn) WriteFrame(ctx context.Context, f proto.Frame) error {
	if c.closeBarrier != nil && f.Type == proto.FrameClose {
		if err := c.closeBarrier.arrive(ctx); err != nil {
			return err
		}
	}
	if c.writeDelay > 0 {
		select {
		case <-time.After(c.writeDelay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.frames = append(c.frames, f)
	return nil
}

func (c *stubFrameConn) Close(string) error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// closeReasons lists the reasons of the close frames written so far.
func (c *stubFrameConn) closeReasons() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, f := range c.frames {
		if f.Type != proto.FrameClose {
			continue
		}
		var cp closePayload
		if err := json.Unmarshal(f.JSON, &cp); err != nil {
			out = append(out, "<malformed>")
			continue
		}
		out = append(out, cp.Reason)
	}
	return out
}

// stubPeer builds a peer whose close frames land in a stub connection. The
// peer has no live WebSocket, so the dispatch only carries control frames.
func stubPeer(t *testing.T, id string, role peerRole) (*peer, *stubFrameConn) {
	t.Helper()
	conn := newStubFrameConn()
	p := newPeer(id, role, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })
	return p, conn
}

// slowStubPeer is stubPeer with a close-frame write that takes delay, so a
// teardown's timing can be measured.
func slowStubPeer(t *testing.T, id string, role peerRole, delay time.Duration) (*peer, *stubFrameConn) {
	t.Helper()
	conn := newStubFrameConn()
	conn.writeDelay = delay
	p := newPeer(id, role, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })
	return p, conn
}

// barrierStubPeer is stubPeer whose close-frame write waits at barrier, so a
// teardown's close frames can only be written while the others are too.
func barrierStubPeer(t *testing.T, id string, role peerRole, barrier *closeWriteBarrier) (*peer, *stubFrameConn) {
	t.Helper()
	conn := newStubFrameConn()
	conn.closeBarrier = barrier
	p := newPeer(id, role, conn, proto.NewDispatch(conn))
	t.Cleanup(func() { _ = p.dispatch.Close() })
	return p, conn
}

// newUnitRig builds a store and handler without any listeners.
func newUnitRig(t *testing.T) (*Store, *Handler) {
	t.Helper()
	st := NewStore(Config{
		SessionTTL:      time.Minute,
		TokenTTL:        time.Minute,
		ExternalURL:     "https://relay.example.test",
		RegisterBurst:   100,
		ClosedRetention: time.Minute,
	})
	t.Cleanup(st.Stop)
	h, _ := newHandler(st, HandlerConfig{})
	return st, h
}

// openSession registers a session with a live host flag: enough for close and
// peer bookkeeping without going through the WebSocket routes.
func openSession(t *testing.T, st *Store) *Session {
	t.Helper()
	sess, err := st.Register(HostInfo{Hostname: "PC-TEST", HostPubkey: "ssh-ed25519 UNIT"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := st.SetHostConnected(sess.ID, true); err != nil {
		t.Fatalf("SetHostConnected: %v", err)
	}
	return sess
}

func assertCloseReason(t *testing.T, st *Store, sessionID, want string) {
	t.Helper()
	sess, ok := st.Get(sessionID)
	if !ok {
		t.Fatalf("session %q missing from the store", sessionID)
	}
	if sess.State != StateClosed || sess.CloseReason != want {
		t.Fatalf("session state=%q reason=%q, want closed/%q", sess.State, sess.CloseReason, want)
	}
}

// waitCloseReasons waits for a stub connection to record exactly the expected
// close reasons, in order.
func waitCloseReasons(t *testing.T, c *stubFrameConn, want ...string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := c.closeReasons(); slices.Equal(got, want) {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("close reasons = %v, want %v", c.closeReasons(), want)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("stream closed") }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("stream closed") }

type shortWriter struct{ n int }

func (w shortWriter) Write(p []byte) (int, error) {
	if w.n > len(p) {
		return len(p), nil
	}
	return w.n, nil
}

// queueFrameConn feeds frames to a real Dispatch, so its overflow path and
// recorded reason are the production ones.
type queueFrameConn struct {
	in     chan proto.Frame
	closed chan struct{}
	once   sync.Once
}

func newQueueFrameConn() *queueFrameConn {
	return &queueFrameConn{in: make(chan proto.Frame, 8), closed: make(chan struct{})}
}

func (c *queueFrameConn) ReadFrame(ctx context.Context) (proto.Frame, error) {
	select {
	case f := <-c.in:
		return f, nil
	case <-c.closed:
		return proto.Frame{}, io.EOF
	case <-ctx.Done():
		return proto.Frame{}, ctx.Err()
	}
}

func (c *queueFrameConn) WriteFrame(context.Context, proto.Frame) error { return nil }
func (c *queueFrameConn) Close(string) error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// TestPeerGoneRecordsOverflowReason pins the bridge attribution: a peer whose
// Dispatch overflowed must close the session with the overflow reason, not
// with the generic host-lost/agent-lost fallback. The reason is what the
// audit record and console show.
func TestPeerGoneRecordsOverflowReason(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)

	fc := newQueueFrameConn()
	dispatch := proto.NewDispatch(fc)
	t.Cleanup(func() { _ = dispatch.Close() })
	p := newPeer(sess.ID, peerHost, fc, dispatch)

	payload := make([]byte, proto.MaxBinaryFrame)
	for i := 0; i < 5; i++ {
		fc.in <- proto.Frame{Type: proto.FrameData, Binary: payload}
	}
	select {
	case <-dispatch.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch did not overflow after exceeding the stream budget")
	}
	if got := dispatch.Reason(); got != proto.CloseReasonStreamBackpressure {
		t.Fatalf("dispatch reason = %q, want %q", got, proto.CloseReasonStreamBackpressure)
	}

	h.peerGone(sess.ID, p)
	assertCloseReason(t, st, sess.ID, proto.CloseReasonStreamBackpressure)
}

// TestCopyStreamBlamesReadFailure pins the rule that a failed read ends the
// source, not the copy's direction. The old io.Copy bridge blamed the host
// whenever the host->agent copy stopped.
func TestCopyStreamBlamesReadFailure(t *testing.T) {
	cases := []struct {
		name     string
		from, to peerRole
		want     string
	}{
		{"host read fails", peerHost, peerAgent, "host-lost"},
		{"agent read fails", peerAgent, peerHost, "agent-lost"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, h := newUnitRig(t)
			sess := openSession(t, st)
			h.copyStream(sess.ID, &peer{role: tc.from}, &peer{role: tc.to}, errReader{}, io.Discard)
			assertCloseReason(t, st, sess.ID, tc.want)
		})
	}
}

// TestCopyStreamBlamesWriteFailure pins the same rule for writes: a failed
// write ends the destination.
func TestCopyStreamBlamesWriteFailure(t *testing.T) {
	cases := []struct {
		name     string
		from, to peerRole
		want     string
	}{
		{"write to host fails", peerAgent, peerHost, "host-lost"},
		{"write to agent fails", peerHost, peerAgent, "agent-lost"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, h := newUnitRig(t)
			sess := openSession(t, st)
			h.copyStream(sess.ID, &peer{role: tc.from}, &peer{role: tc.to},
				bytes.NewReader([]byte("ssh banner")), errWriter{})
			assertCloseReason(t, st, sess.ID, tc.want)
		})
	}
}

// TestCopyStreamShortWriteEndsDestination covers a writer that accepts fewer
// bytes than it was given without reporting an error, which is just as broken
// as one that reports an error.
func TestCopyStreamShortWriteEndsDestination(t *testing.T) {
	for _, n := range []int{0, 4} {
		st, h := newUnitRig(t)
		sess := openSession(t, st)
		h.copyStream(sess.ID, &peer{role: peerHost}, &peer{role: peerAgent},
			bytes.NewReader([]byte("ssh banner")), shortWriter{n: n})
		assertCloseReason(t, st, sess.ID, "agent-lost")
	}
}

// TestCopyStreamFullWriteThenEOFBlamesSource is the counter-case: a writer
// that takes every byte must not be blamed when the source then reports EOF.
func TestCopyStreamFullWriteThenEOFBlamesSource(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)
	var dst bytes.Buffer
	h.copyStream(sess.ID, &peer{role: peerAgent}, &peer{role: peerHost},
		bytes.NewReader([]byte("ssh banner")), &dst)
	if got := dst.String(); got != "ssh banner" {
		t.Fatalf("written bytes = %q, want %q", got, "ssh banner")
	}
	assertCloseReason(t, st, sess.ID, "agent-lost")
}

// TestCloseOnExitUsesSessionReason pins the wire reason to the session record.
// When the host drops while the agent is still handshaking, the agent handler
// returns with the session already closed; the agent must see host-lost, not
// the handler's generic agent-closed.
func TestCloseOnExitUsesSessionReason(t *testing.T) {
	st, h := newUnitRig(t)

	closed := openSession(t, st)
	if err := st.Close(closed.ID, "host-lost"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	p, conn := stubPeer(t, closed.ID, peerAgent)
	h.closeOnExit(closed.ID, "agent-closed", p)
	waitCloseReasons(t, conn, "host-lost")

	open := openSession(t, st)
	openPeer, openConn := stubPeer(t, open.ID, peerAgent)
	h.closeOnExit(open.ID, "agent-closed", openPeer)
	waitCloseReasons(t, openConn, "agent-closed")

	// A connection that never joined a session has no record to consult.
	loner := newStubFrameConn()
	lonerPeer := newPeer("", peerAgent, loner, proto.NewDispatch(loner))
	t.Cleanup(func() { _ = lonerPeer.dispatch.Close() })
	h.closeOnExit("", "agent-closed", lonerPeer)
	waitCloseReasons(t, loner, "agent-closed")
}

// TestAddPeerRejectsClosedSession covers a peer that registers after the
// session closed: no teardown will run for it, so it must be closed on the
// spot with the recorded reason instead of being retained.
func TestAddPeerRejectsClosedSession(t *testing.T) {
	st, h := newUnitRig(t)

	sess := openSession(t, st)
	if err := st.Close(sess.ID, "ttl"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	late, lateConn := stubPeer(t, sess.ID, peerHost)
	if h.addPeer(sess.ID, late) {
		t.Fatal("addPeer accepted a peer for a closed session")
	}
	waitCloseReasons(t, lateConn, "ttl")
	h.mu.Lock()
	left := len(h.peers)
	h.mu.Unlock()
	if left != 0 {
		t.Fatalf("handler kept %d peer entries for a closed session", left)
	}

	ghost, ghostConn := stubPeer(t, "missing-session", peerHost)
	if h.addPeer("missing-session", ghost) {
		t.Fatal("addPeer accepted a peer for an unknown session")
	}
	waitCloseReasons(t, ghostConn, "session-closed")
}

// TestAddPeerKeepsLiveSession is the counter-case for the closed-session
// check: a live session keeps the peer and closes nothing.
func TestAddPeerKeepsLiveSession(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)

	p, conn := stubPeer(t, sess.ID, peerHost)
	if !h.addPeer(sess.ID, p) {
		t.Fatal("addPeer rejected a live session")
	}
	if got := h.liveHost(sess.ID); got != p {
		t.Fatal("liveHost did not return the added peer")
	}
	if reasons := conn.closeReasons(); len(reasons) != 0 {
		t.Fatalf("live peer was closed: %v", reasons)
	}
}

// TestAddPeerReplacesSameRole covers the defensive path for a second
// connection of the same role: the old one is closed instead of left live and
// unreachable.
func TestAddPeerReplacesSameRole(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)

	oldPeer, oldConn := stubPeer(t, sess.ID, peerHost)
	fresh, freshConn := stubPeer(t, sess.ID, peerHost)
	if !h.addPeer(sess.ID, oldPeer) || !h.addPeer(sess.ID, fresh) {
		t.Fatal("addPeer rejected a live session")
	}
	waitCloseReasons(t, oldConn, "replaced")
	if got := h.liveHost(sess.ID); got != fresh {
		t.Fatal("liveHost did not return the replacement peer")
	}
	if reasons := freshConn.closeReasons(); len(reasons) != 0 {
		t.Fatalf("replacement peer was closed: %v", reasons)
	}
}

// TestHostGoneKeepsPeerForTeardown pins the half of the fix that keeps peer
// references until teardown: a peer reporting its own disconnect must not hide
// the other side (or itself) from the close notification.
func TestHostGoneKeepsPeerForTeardown(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)

	hostPeer, hostConn := stubPeer(t, sess.ID, peerHost)
	agentPeer, agentConn := stubPeer(t, sess.ID, peerAgent)
	if !h.addPeer(sess.ID, hostPeer) || !h.addPeer(sess.ID, agentPeer) {
		t.Fatal("addPeer rejected a live session")
	}

	h.hostGone(sess.ID)

	waitCloseReasons(t, hostConn, "host-lost")
	waitCloseReasons(t, agentConn, "host-lost")
	assertCloseReason(t, st, sess.ID, "host-lost")
}

// TestTeardownClosesPeersConcurrently pins that teardown closes both peers in
// parallel: a teardown costs one peer's close, not two. The stubs rendezvous on
// their close-frame writes, so with serial closes the first write never
// completes and its missing frame fails the test; the deadline is only a
// backstop for a teardown that never returns, so machine load cannot flip the
// verdict the way a "faster than 2×delay" stopwatch can.
func TestTeardownClosesPeersConcurrently(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)

	barrier := newCloseWriteBarrier(2)
	hostPeer, hostConn := barrierStubPeer(t, sess.ID, peerHost, barrier)
	agentPeer, agentConn := barrierStubPeer(t, sess.ID, peerAgent, barrier)
	if !h.addPeer(sess.ID, hostPeer) || !h.addPeer(sess.ID, agentPeer) {
		t.Fatal("addPeer rejected a live session")
	}

	done := make(chan struct{})
	go func() {
		h.teardown(sess.ID, "ttl")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("teardown did not return within 30s: host close frames = %v, agent close frames = %v",
			hostConn.closeReasons(), agentConn.closeReasons())
	}

	// Each frame was written while the other peer was writing its own, so both
	// peers were closing at the same time.
	if got := hostConn.closeReasons(); !slices.Equal(got, []string{"ttl"}) {
		t.Fatalf("host close frames = %v, want [ttl]", got)
	}
	if got := agentConn.closeReasons(); !slices.Equal(got, []string{"ttl"}) {
		t.Fatalf("agent close frames = %v, want [ttl]", got)
	}
}

// TestTeardownWaitsForBothPeerCloses pins teardown's wait. The peer closes run
// in goroutines, so when teardown returns both close frames must already be out:
// callers such as shutdown drain the store's close subscribers before the audit
// file closes. Without the wait, teardown returns while the slow frame writes
// are still in flight and this test sees neither frame.
func TestTeardownWaitsForBothPeerCloses(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)

	const delay = 100 * time.Millisecond
	hostPeer, hostConn := slowStubPeer(t, sess.ID, peerHost, delay)
	agentPeer, agentConn := slowStubPeer(t, sess.ID, peerAgent, delay)
	if !h.addPeer(sess.ID, hostPeer) || !h.addPeer(sess.ID, agentPeer) {
		t.Fatal("addPeer rejected a live session")
	}

	// Call the close subscriber directly instead of going through the store's
	// asynchronous fan-out, so the assertions observe teardown's own return.
	start := time.Now()
	h.teardown(sess.ID, "ttl")
	elapsed := time.Since(start)

	if got := hostConn.closeReasons(); !slices.Equal(got, []string{"ttl"}) {
		t.Fatalf("host close frames when teardown returned = %v, want [ttl]", got)
	}
	if got := agentConn.closeReasons(); !slices.Equal(got, []string{"ttl"}) {
		t.Fatalf("agent close frames when teardown returned = %v, want [ttl]", got)
	}
	// Guards against a stub that writes instantly and makes the frame check
	// pass without teardown ever waiting for anything.
	if elapsed < delay {
		t.Fatalf("teardown returned in %s, faster than one close-frame write (%s)", elapsed, delay)
	}
}

// TestHeartbeatReasonReachesStoreAndOtherPeer pins the P2-1 path for a failed
// heartbeat write: once the heartbeat loop marks the peer as failed, the gone
// handler records heartbeat-timeout on the session and closes the other peer
// with the same reason.
func TestHeartbeatReasonReachesStoreAndOtherPeer(t *testing.T) {
	st, h := newUnitRig(t)
	sess := openSession(t, st)
	hostPeer, _ := stubPeer(t, sess.ID, peerHost)
	agentPeer, agentConn := stubPeer(t, sess.ID, peerAgent)
	if !h.addPeer(sess.ID, hostPeer) || !h.addPeer(sess.ID, agentPeer) {
		t.Fatal("addPeer rejected a live session")
	}
	hostPeer.heartbeatFailed.Store(true)
	h.hostGoneWith(sess.ID, peerCloseReason(hostPeer, ""))
	assertCloseReason(t, st, sess.ID, "heartbeat-timeout")
	waitCloseReasons(t, agentConn, "heartbeat-timeout")
}
