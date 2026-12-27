package host

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

type fakeUI struct {
	mu       sync.Mutex
	codes    []string
	statuses []string
}

func (f *fakeUI) Show(code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes = append(f.codes, code)
}

func (f *fakeUI) ShowStatus(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, text)
}

func (f *fakeUI) snapshot() (codes, statuses []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.codes...), append([]string(nil), f.statuses...)
}

func startRelay(t *testing.T) (*relay.Store, *httptest.Server) {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:  time.Minute,
		TokenTTL:    time.Minute,
		ExternalURL: "https://relay.example.test",
	})
	hand := relay.NewHandler(st, nil)
	srv := httptest.NewServer(hand)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return st, srv
}

func wsBase(srv *httptest.Server) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

func TestConnectRegistersAndShowsCode(t *testing.T) {
	st, srv := startRelay(t)
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	codes, _ := ui.snapshot()
	if len(codes) != 1 {
		t.Fatalf("UI showed %d codes, want 1", len(codes))
	}
	code := codes[0]
	if len(code) != 7 || code[4] != '-' {
		t.Fatalf("shown pairing code is invalid")
	}
	if conn.Code() != code {
		t.Fatal("Conn.Code() differs from the code shown in the UI")
	}
	pending := st.Pending()
	if len(pending) != 1 {
		t.Fatalf("pending sessions = %d, want 1", len(pending))
	}
	if pending[0].Code != code {
		t.Fatal("server and client pairing codes differ")
	}
	if conn.SessionID() != pending[0].ID {
		t.Fatalf("session id mismatch: client %q server %q", conn.SessionID(), pending[0].ID)
	}
	hostPubkey := pending[0].HostPubkey
	if !strings.HasPrefix(hostPubkey, "ssh-ed25519 ") {
		t.Fatalf("host key was not uploaded with hello: %q", hostPubkey)
	}
	if conn.HostPubkey() != hostPubkey {
		t.Fatalf("Conn.HostPubkey() = %q, session has %q", conn.HostPubkey(), hostPubkey)
	}
}

// connectAgent performs the v2 first-frame authentication and returns the
// relay's ready payload.
type hostReady struct {
	SessionID  string `json:"session_id"`
	HostPubkey string `json:"host_pubkey"`
	Deadline   string `json:"deadline"`
}

func connectAgent(t *testing.T, srv *httptest.Server, token, pubkey string) (*websocket.Conn, *proto.Dispatch, hostReady) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsBase(srv)+"/ws/agent", nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}
	fc := proto.NewFrameConn(ws)
	dispatch := proto.NewDispatch(fc)
	hello, _ := json.Marshal(map[string]string{"token": token, "pubkey": pubkey})
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameAgentHello, JSON: hello}); err != nil {
		t.Fatalf("agent-hello: %v", err)
	}
	f, err := dispatch.ReadControl(ctx)
	if err != nil || f.Type != proto.FrameReady {
		// f is the agent-side ready frame: %+v prints its json.RawMessage as
		// byte values, and ready (session deadline, host pubkey) carries no
		// pairing code.
		t.Fatalf("agent ready frame = %+v, err %v", f, err)
	}
	var ready hostReady
	if err := json.Unmarshal(f.JSON, &ready); err != nil {
		t.Fatalf("decode ready: %v", err)
	}
	return ws, dispatch, ready
}

func TestWaitApprovedReturnsAgentPubkeyAndDeadline(t *testing.T) {
	st, srv := startRelay(t)
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	session, ok := st.Get(conn.SessionID())
	if !ok {
		t.Fatal("session missing")
	}
	token, err := st.Approve(conn.SessionID(), session.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_, _, ready := connectAgent(t, srv, token, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTTEST agent")
	if ready.HostPubkey != conn.HostPubkey() {
		t.Fatalf("ready host_pubkey = %q, want %q", ready.HostPubkey, conn.HostPubkey())
	}

	approval, err := conn.WaitApproved(ctx)
	if err != nil {
		t.Fatalf("WaitApproved: %v", err)
	}
	if approval.Pubkey != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTTEST agent" {
		t.Fatalf("approved pubkey = %q", approval.Pubkey)
	}
	if approval.Deadline.IsZero() || time.Until(approval.Deadline) > time.Minute {
		t.Fatalf("approved deadline = %v, want within the session TTL", approval.Deadline)
	}
}

func TestWaitApprovedFailsWhenRelayCloses(t *testing.T) {
	st, srv := startRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	if err := st.Close(conn.SessionID(), "operator-cancelled"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, err = conn.WaitApproved(ctx)
	if err == nil || !strings.Contains(err.Error(), "operator-cancelled") {
		t.Fatalf("WaitApproved after close = %v, want the close reason", err)
	}
}

func TestContextCancelExitsCleanly(t *testing.T) {
	_, srv := startRelay(t)
	ctx, cancel := context.WithCancel(context.Background())

	conn, err := Connect(ctx, Config{ServerURL: srv.URL, UI: &fakeUI{}})
	if err != nil {
		cancel()
		t.Fatalf("Connect: %v", err)
	}

	waitErr := make(chan error, 1)
	go func() {
		_, err := conn.WaitApproved(ctx)
		waitErr <- err
	}()

	cancel()
	select {
	case err := <-waitErr:
		if err == nil {
			t.Fatal("WaitApproved returned nil after cancel")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitApproved did not return after context cancel")
	}

	deadline := time.Now().Add(3 * time.Second)
	for conn.readerRunning() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if conn.readerRunning() {
		t.Fatal("reader goroutine still running after cancel")
	}
	conn.Close()
}

func TestConnectWakeBudget(t *testing.T) {
	// A 5xx response is a transient failure (for example a PaaS cold start):
	// Connect must keep retrying within the wake budget instead of failing on
	// the first attempt.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "cold start", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui, WakeBudget: 600 * time.Millisecond})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Connect against a cold-starting server returned nil error")
	}
	if !strings.Contains(err.Error(), "服务端在") {
		t.Fatalf("wake-budget error = %v, want an explicit wake-up message", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Connect retried past its budget: %v", elapsed)
	}
	_, statuses := ui.snapshot()
	if len(statuses) == 0 {
		t.Fatal("UI never reported a wake-up attempt")
	}
	if !strings.Contains(statuses[0], "服务端唤醒中") {
		t.Fatalf("wake-up status = %q", statuses[0])
	}
}

// TestConnectRefusedFailsFast covers P3: a refused connection is permanent, so
// Connect must fail immediately with a Chinese hint instead of retrying for
// the whole wake budget.
func TestConnectRefusedFailsFast(t *testing.T) {
	_, srv := startRelay(t)
	srv.Close() // force connection refused
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui, WakeBudget: 2 * time.Second})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Connect against a closed server returned nil error")
	}
	if !strings.Contains(err.Error(), "拒绝连接") {
		t.Fatalf("refused connection error = %v, want a Chinese refusal hint", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Connect retried a refused connection for %v", elapsed)
	}
	_, statuses := ui.snapshot()
	if len(statuses) != 0 {
		t.Fatalf("refused connection reported wake-up retries: %v", statuses)
	}
}

func TestDialFailureClassification(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: testConnRefusedErr()}}
	var permanent *permanentConnectError
	if err := dialFailure(refused, nil); !errors.As(err, &permanent) {
		t.Fatalf("ECONNREFUSED classified as transient: %v", err)
	}
	dnsNotFound := &net.DNSError{Err: "no such host", Name: "missing.invalid", IsNotFound: true}
	if err := dialFailure(dnsNotFound, nil); !errors.As(err, &permanent) {
		t.Fatalf("DNS not-found classified as transient: %v", err)
	}
	if err := dialFailure(errors.New("bad status"), &http.Response{StatusCode: http.StatusNotFound}); !errors.As(err, &permanent) {
		t.Fatalf("HTTP 404 classified as transient: %v", err)
	}
	transient := []struct {
		name string
		err  error
		resp *http.Response
	}{
		{"503 cold start", errors.New("bad status"), &http.Response{StatusCode: http.StatusServiceUnavailable}},
		{"timeout", &net.DNSError{Err: "i/o timeout", Name: "slow.invalid", IsTimeout: true}, nil},
		{"429 rate limited", errors.New("bad status"), &http.Response{StatusCode: http.StatusTooManyRequests}},
		{"408 request timeout", errors.New("bad status"), &http.Response{StatusCode: http.StatusRequestTimeout}},
	}
	for _, tc := range transient {
		if err := dialFailure(tc.err, tc.resp); errors.As(err, &permanent) {
			t.Fatalf("%s classified as permanent: %v", tc.name, err)
		}
	}
}

func TestConnectRequiresServerURL(t *testing.T) {
	old := DefaultServerURL
	DefaultServerURL = ""
	t.Cleanup(func() { DefaultServerURL = old })

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := Connect(ctx, Config{})
	if err == nil || !strings.Contains(err.Error(), "服务端地址") {
		t.Fatalf("Connect without any server URL = %v, want a build-configuration error", err)
	}
}

func TestConnectUsesBakedServerURL(t *testing.T) {
	_, srv := startRelay(t)
	old := DefaultServerURL
	DefaultServerURL = srv.URL
	t.Cleanup(func() { DefaultServerURL = old })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Connect(ctx, Config{})
	if err != nil {
		t.Fatalf("Connect with baked DefaultServerURL: %v", err)
	}
	defer conn.Close()
	if conn.Code() == "" {
		t.Fatal("baked-server connection has no pairing code")
	}
}

// TestQueueAckAppliesBackpressure covers a full ack buffer: an acknowledgement
// must wait for room instead of being dropped, because a dropped start/result
// ack would pause the session for a reason the relay never caused.
func TestQueueAckAppliesBackpressure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &Conn{acks: make(chan Ack, 1), ctx: ctx}

	conn.queueAck(Ack{Kind: "file", ID: 1, Phase: "start"})
	delivered := make(chan struct{})
	go func() {
		conn.queueAck(Ack{Kind: "file", ID: 2, Phase: "result"})
		close(delivered)
	}()
	select {
	case <-delivered:
		t.Fatal("second ack was not blocked by the full buffer")
	case <-time.After(50 * time.Millisecond):
	}
	if got := <-conn.acks; got.ID != 1 {
		t.Fatalf("first buffered ack = %+v", got)
	}
	select {
	case <-delivered:
	case <-time.After(time.Second):
		t.Fatal("blocked ack was not released after room appeared")
	}
	if got := <-conn.acks; got.ID != 2 {
		t.Fatalf("second buffered ack = %+v", got)
	}
}

// TestQueueAckUnblocksWhenSessionEnds keeps a dead session from wedging the
// frame reader on a full ack buffer.
func TestQueueAckUnblocksWhenSessionEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	conn := &Conn{acks: make(chan Ack, 1), ctx: ctx}
	conn.queueAck(Ack{ID: 1})

	done := make(chan struct{})
	go func() {
		conn.queueAck(Ack{ID: 2})
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("queueAck stayed blocked after the connection context ended")
	}
}

// TestReadLoopRoutesStartRefusals pins the host side of the relay's
// per-session pending-cap refusal: a cmd-error with reason too-many-pending
// carries the refused (kind, id) and must not mark the audit channel failed or
// feed the hard-pause channel; other cmd-error reasons keep the outage path.
func TestReadLoopRoutesStartRefusals(t *testing.T) {
	conn, fc := newScriptedServeConn(t)

	// Two other begins wait for their own starts; the refusal for (file, 7)
	// must close only that channel.
	otherID := conn.watchStartRefusal("file", 8)
	otherKind := conn.watchStartRefusal("command", 7)
	refused := conn.watchStartRefusal("file", 7)

	fc.in <- proto.Frame{Type: proto.FrameCmdError, JSON: []byte(`{"reason":"too-many-pending","kind":"file","id":7}`)}
	select {
	case <-refused:
	case <-time.After(time.Second):
		t.Fatal("start refusal was not routed to the waiting start")
	}
	if conn.AuditFailed() {
		t.Fatal("start refusal marked the audit channel failed")
	}
	select {
	case reason := <-conn.AuditSeen():
		t.Fatalf("start refusal reached the hard-pause channel with %q", reason)
	default:
	}
	for name, ch := range map[string]<-chan struct{}{"file/8": otherID, "command/7": otherKind} {
		select {
		case <-ch:
			t.Fatalf("refusal woke the unrelated waiter %s", name)
		default:
		}
	}

	// An outage cmd-error still takes the existing path.
	fc.in <- proto.Frame{Type: proto.FrameCmdError, JSON: []byte(`{"reason":"audit-unavailable"}`)}
	select {
	case reason := <-conn.AuditSeen():
		if reason != "audit-unavailable" {
			t.Fatalf("outage reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("outage cmd-error did not reach AuditSeen")
	}
	if !conn.AuditFailed() {
		t.Fatal("outage cmd-error did not mark the audit channel failed")
	}
}

// TestReadLoopRoutesResultRefusals pins the host side of the relay's
// result-without-start refusal: a cmd-error that names the (kind, id) is a
// refusal of that one record (the relay already settled it as unknown), not an
// audit outage. It must wake only that result's waiter, leave the audit channel
// unfailed and never reach the hard-pause channel, because a session ending
// would otherwise report a pause it never needed.
func TestReadLoopRoutesResultRefusals(t *testing.T) {
	conn, fc := newScriptedServeConn(t)

	watched := conn.watchResultRefusal("file", 8)
	otherKind := conn.watchResultRefusal("command", 7)
	refused := conn.watchResultRefusal("command", 9)

	fc.in <- proto.Frame{Type: proto.FrameCmdError, JSON: []byte(`{"reason":"result-without-start","kind":"command","id":9}`)}
	select {
	case <-refused:
	case <-time.After(time.Second):
		t.Fatal("result refusal was not routed to the waiting result")
	}
	if conn.AuditFailed() {
		t.Fatal("result refusal marked the audit channel failed")
	}
	select {
	case reason := <-conn.AuditSeen():
		t.Fatalf("result refusal reached the hard-pause channel with %q", reason)
	default:
	}
	for name, ch := range map[string]<-chan struct{}{"file/8": watched, "command/7": otherKind} {
		select {
		case <-ch:
			t.Fatalf("refusal woke the unrelated waiter %s", name)
		default:
		}
	}

	// A refusal without a name (an older relay) keeps the outage path.
	fc.in <- proto.Frame{Type: proto.FrameCmdError, JSON: []byte(`{"reason":"result-without-start"}`)}
	select {
	case reason := <-conn.AuditSeen():
		if reason != "result-without-start" {
			t.Fatalf("unnamed refusal reason = %q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("unnamed result refusal did not reach AuditSeen")
	}
	if !conn.AuditFailed() {
		t.Fatal("unnamed result refusal did not mark the audit channel failed")
	}
}

// TestReadLoopNeverBlocksOnAuditFailures pins that an audit outage can never
// stall the host read loop. The audit channel holds one reason; with a
// blocking hand-off, a second cmd-error while nobody (no waiting command)
// consumes it parks the loop, and every frame behind it — the relay's acks and
// its close frame — is head-blocked until the control queue overflows and ends
// the session. The newest reason must still be the one the gate reads.
func TestReadLoopNeverBlocksOnAuditFailures(t *testing.T) {
	conn, fc := newScriptedServeConn(t)

	// Nobody consumes AuditSeen here.
	for _, reason := range []string{"audit-unavailable", "write-failed", "relay-shutdown"} {
		raw, _ := json.Marshal(map[string]string{"reason": reason})
		fc.in <- proto.Frame{Type: proto.FrameCmdError, JSON: raw}
	}

	// Frames are handled in order, so this ack reaching the gate proves the
	// loop kept reading past the unread audit failures.
	fc.in <- proto.Frame{Type: proto.FrameAck, JSON: []byte(`{"kind":"command","id":3,"phase":"start"}`)}
	select {
	case ack := <-conn.Acks():
		if ack.ID != 3 || ack.Phase != "start" {
			t.Fatalf("ack = %+v, want command/3 start", ack)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read loop stopped consuming frames while AuditSeen was unread")
	}

	select {
	case reason := <-conn.AuditSeen():
		if reason != "relay-shutdown" {
			t.Fatalf("AuditSeen = %q, want the newest reason relay-shutdown", reason)
		}
	default:
		t.Fatal("AuditSeen holds no reason after the cmd-errors")
	}

	// The heartbeat still gets its answer while the audit failure is unread:
	// a stalled read loop would stop the pong and the relay would drop the
	// session as half-dead.
	fc.in <- proto.Frame{Type: proto.FramePing}
	deadline := time.Now().Add(5 * time.Second)
	ponged := false
	for !ponged && time.Now().Before(deadline) {
		select {
		case fr := <-fc.writes:
			if fr.Type == proto.FramePong {
				ponged = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !ponged {
		t.Fatal("no pong while an unread audit failure was pending")
	}

	// The close frame behind them is still processed: the loop is not
	// head-blocked, so the host sees the relay's reason instead of a stall.
	fc.in <- proto.Frame{Type: proto.FrameClose, JSON: []byte(`{"reason":"agent-lost"}`)}
	select {
	case <-conn.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("close frame was not processed after unread audit failures")
	}
	var closeErr *RelayCloseError
	if err := conn.Err(); !errors.As(err, &closeErr) || closeErr.Reason != "agent-lost" {
		t.Fatalf("Err() = %v, want RelayCloseError agent-lost", err)
	}
}

// refusalRelay accepts the host WebSocket, reads the hello frame and refuses
// the registration with the given reason. The returned counter counts the
// registration attempts the relay saw.
func refusalRelay(t *testing.T, reason string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var attempts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		fc := proto.NewFrameConn(ws)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := fc.ReadFrame(ctx); err != nil {
			return
		}
		attempts.Add(1)
		raw, _ := json.Marshal(closePayload{Reason: reason})
		_ = fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameClose, JSON: raw})
	}))
	t.Cleanup(srv.Close)
	return srv, &attempts
}

// TestConnectRegistrationRefusalClassification covers B10: a refusal that
// retries can never fix (the relay rejected our hello: version or build
// mismatch) must fail immediately, while a capacity refusal (rate limited,
// too many pending sessions) stays inside the wake budget because it clears on
// its own.
//
// The retryable half runs inside a wake budget that is far below the
// production 500 ms backoff and far above the injected 10 ms one: the old
// test only asked for a second attempt inside a 30 s budget, which any
// backoff could satisfy, so the injection proved nothing.
func TestConnectRegistrationRefusalClassification(t *testing.T) {
	permanent := []string{
		"protocol-error",
		"protocol-error: malformed hello",
		"protocol-error: host_pubkey missing",
		"protocol-error: hostname too long",
	}
	for _, reason := range permanent {
		srv, attempts := refusalRelay(t, reason)
		ui := &fakeUI{}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui, WakeBudget: 30 * time.Second})
		elapsed := time.Since(start)
		cancel()
		if err == nil {
			t.Fatalf("%s: Connect returned nil error", reason)
		}
		if !strings.Contains(err.Error(), "协议不匹配") {
			t.Fatalf("%s: error = %v, want the Chinese version-mismatch hint", reason, err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("%s: permanent refusal retried for %v", reason, elapsed)
		}
		if _, statuses := ui.snapshot(); len(statuses) != 0 {
			t.Fatalf("%s: permanent refusal reported wake-up retries: %v", reason, statuses)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("%s: permanent refusal was attempted %d times, want 1", reason, got)
		}
	}

	retryable := []string{"rate-limited", "too-many-pending", "registration-failed"}
	for _, reason := range retryable {
		t.Run(reason, func(t *testing.T) {
			srv, attempts := refusalRelay(t, reason)
			ui := &fakeUI{}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			// The wake budget sits clearly below the production 500 ms backoff
			// and clearly above the injected 10 ms one. If the client fell back
			// to the production delay, the very first backoff would already
			// blow the budget and no second attempt would ever reach the relay,
			// so the attempt count pins the injected backoff.
			start := time.Now()
			_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui, WakeBudget: 200 * time.Millisecond, retryBackoff: 10 * time.Millisecond})
			elapsed := time.Since(start)
			// The classification: a capacity refusal keeps the client inside
			// the wake budget, so a second attempt happens instead of an
			// immediate permanent failure.
			if err == nil {
				t.Fatalf("%s: Connect returned nil error", reason)
			}
			if strings.Contains(err.Error(), "协议不匹配") {
				t.Fatalf("%s: transient refusal reported as permanent: %v", reason, err)
			}
			if !strings.Contains(err.Error(), "服务端在") {
				t.Fatalf("%s: error = %v, want the wake-budget message", reason, err)
			}
			if got := attempts.Load(); got < 2 {
				t.Fatalf("%s: transient refusal was attempted %d time(s) inside the 200ms wake budget, want the retry to happen", reason, got)
			}
			if elapsed > 5*time.Second {
				t.Fatalf("%s: Connect took %v, want it to stop when the wake budget is spent", reason, elapsed)
			}
		})
	}
}

// TestConnectRetryableRefusalEndsWithWakeBudgetMessage pins the other half of
// the retryable classification: the client keeps retrying until the wake
// budget is spent and then says so, instead of failing with a permanent
// version-mismatch hint.
func TestConnectRetryableRefusalEndsWithWakeBudgetMessage(t *testing.T) {
	srv, _ := refusalRelay(t, "rate-limited")
	ui := &fakeUI{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Connect(ctx, Config{ServerURL: srv.URL, UI: ui, WakeBudget: 300 * time.Millisecond, retryBackoff: 10 * time.Millisecond})
	if err == nil {
		t.Fatal("Connect returned nil error")
	}
	if strings.Contains(err.Error(), "协议不匹配") {
		t.Fatalf("transient refusal reported as permanent: %v", err)
	}
	if !strings.Contains(err.Error(), "服务端在") {
		t.Fatalf("error = %v, want the wake-budget message", err)
	}
}
