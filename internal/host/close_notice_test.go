package host

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MisonL/quickrelay/internal/relay"
)

func TestCloseNoticeMapsKnownReasons(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		want  string
		known bool
	}{
		{
			name: "code expired",
			err:  &RelayCloseError{Reason: "code-expired"},
			want: "配对码已过期，请重新运行本程序获取新配对码。",
		},
		{
			name: "agent lost",
			err:  &RelayCloseError{Reason: "agent-lost"},
			want: "运维端已断开，会话结束。",
		},
		{
			name: "host lost",
			err:  &RelayCloseError{Reason: "host-lost"},
			want: "用户端已断开，会话结束。",
		},
		{
			// The agent's orderly quit must not read like an abnormal
			// disconnect (agent-lost) or an unexplained close.
			name: "agent quit",
			err:  &RelayCloseError{Reason: "agent-quit"},
			want: "运维端已结束会话。",
		},
		{
			name: "relay ttl",
			err:  &RelayCloseError{Reason: "ttl"},
			want: "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。",
		},
		{
			// An output flood is not a peer disconnect; the operator needs a
			// next step, not an English internal reason.
			name: "stream backpressure",
			err:  &RelayCloseError{Reason: "stream-backpressure"},
			want: "输出量超过安全上限，会话已结束。请缩小输出范围（例如分页查看、用 grep 过滤或重定向到文件）后重新运行本程序。",
		},
		{
			name: "control overflow",
			err:  &RelayCloseError{Reason: "control-overflow"},
			want: "控制通道过载，会话已结束。请重新运行本程序获取新配对码后重试。",
		},
		{
			// Both overflow reasons share the same operator-facing wording.
			name: "control send overflow",
			err:  &RelayCloseError{Reason: "control-send-overflow"},
			want: "控制通道过载，会话已结束。请重新运行本程序获取新配对码后重试。",
		},
		{
			name: "local expiry",
			err:  ErrSessionExpired,
			want: "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。",
		},
		{
			name: "relay shutdown",
			err:  &RelayCloseError{Reason: "relay-shutdown"},
			want: "服务端已关闭会话（重启或升级），请重新运行本程序获取新配对码。",
		},
		{
			name: "heartbeat timeout",
			err:  &RelayCloseError{Reason: "heartbeat-timeout"},
			want: "与服务端的连接心跳超时，会话已结束；请检查网络后重新运行本程序。",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, known := CloseNotice(tc.err)
			if got != tc.want {
				t.Fatalf("CloseNotice(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if !known {
				t.Fatalf("CloseNotice(%v) did not report a known reason", tc.err)
			}
		})
	}
}

func TestCloseNoticeKeepsOtherReasons(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "unknown relay reason keeps the wire text",
			err:  &RelayCloseError{Reason: "some-unknown-reason"},
			want: "host: relay closed the session: some-unknown-reason",
		},
		{
			name: "wrapped known reason is still mapped",
			err:  fmt.Errorf("host: serve: %w", &RelayCloseError{Reason: "code-expired"}),
			want: "配对码已过期，请重新运行本程序获取新配对码。",
		},
		{
			name: "wrapped unknown reason keeps the wire text",
			err:  fmt.Errorf("host: serve: %w", &RelayCloseError{Reason: "some-unknown-reason"}),
			want: "host: serve: host: relay closed the session: some-unknown-reason",
		},
		{
			name: "non relay error is unchanged",
			err:  ErrConnClosed,
			want: "host: connection to relay closed",
		},
		{
			name: "nil error yields empty text",
			err:  nil,
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, known := CloseNotice(tc.err)
			if got != tc.want {
				t.Fatalf("CloseNotice(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if known != strings.Contains(tc.name, "wrapped known") {
				t.Fatalf("CloseNotice(%v) known = %v, want the wrapped-known case to map", tc.err, known)
			}
		})
	}
}

func TestRelayCloseErrorErrorTextUnchanged(t *testing.T) {
	err := error(&RelayCloseError{Reason: "code-expired"})
	want := "host: relay closed the session: code-expired"
	if err.Error() != want {
		t.Fatalf("Error() = %q, want %q", err.Error(), want)
	}
	var closed *RelayCloseError
	if !errors.As(err, &closed) {
		t.Fatal("errors.As did not match RelayCloseError")
	}
}

// TestReadLoopStoresCloseReason drives a real relay close ("code-expired")
// through the connection's read loop and asserts the settled error is
// RelayCloseError, not the generic ErrConnClosed. This is the wiring the
// user-facing line depends on; reverting readLoop to fmt.Errorf fails here.
func TestReadLoopStoresCloseReason(t *testing.T) {
	st, srv := startRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	if err := st.Close(conn.SessionID(), "code-expired"); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case <-conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done did not close after the relay closed the session")
	}
	settled := conn.ErrAfter(0)
	var closed *RelayCloseError
	if !errors.As(settled, &closed) || closed.Reason != "code-expired" {
		t.Fatalf("ErrAfter(0) = %v, want RelayCloseError{code-expired}", settled)
	}
	text, known := CloseNotice(settled)
	if !known || text != "配对码已过期，请重新运行本程序获取新配对码。" {
		t.Fatalf("CloseNotice = %q (known %v)", text, known)
	}
	// ErrAfter still reports the settled error once Done has closed.
	if later := conn.ErrAfter(50 * time.Millisecond); later == nil {
		t.Fatal("ErrAfter after Done returned nil")
	}
}

// TestErrAfterTimesOutWhileAlive is the Ctrl-C path: the relay is still
// connected, so the bounded wait must expire instead of blocking the print.
func TestErrAfterTimesOutWhileAlive(t *testing.T) {
	_, srv := startRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	if err := conn.ErrAfter(50 * time.Millisecond); err != nil {
		t.Fatalf("ErrAfter on a live connection = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed < 40*time.Millisecond {
		t.Fatalf("ErrAfter returned after %v, want the timeout to elapse", elapsed)
	}
}

// TestSessionDeadlineReturnsExpiredSentinel drives Serve to the session's own
// deadline and asserts the end is reported as ErrSessionExpired rather than a
// nil return that later reads as a lost connection.
func TestSessionDeadlineReturnsExpiredSentinel(t *testing.T) {
	rig := newSecureRigWith(t, 2*time.Second, Options{SFTP: SFTPSubsystem, AuditTimeout: 2 * time.Second})
	dialSSHClient(t, rig)

	var err error
	select {
	case err = <-rig.serveErr:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return at the session deadline")
	}
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Serve at the deadline = %v, want ErrSessionExpired", err)
	}
	text, known := CloseNotice(err)
	if !known || text != "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。" {
		t.Fatalf("CloseNotice(session expiry) = %q (known %v)", text, known)
	}
}

// TestCallerCancelIsNotSessionExpiry keeps Ctrl-C distinct: cancelling the
// caller's context ends Serve without the expiry sentinel.
func TestCallerCancelIsNotSessionExpiry(t *testing.T) {
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute, ExternalURL: "https://relay.example.test"})
	srv := httptest.NewServer(relay.NewHandler(st, nil))
	t.Cleanup(func() { srv.Close(); st.Stop() })

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	sess, ok := st.Get(conn.SessionID())
	if !ok {
		t.Fatal("session missing")
	}
	token, err := st.Approve(conn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	_, pubkey := newAgentKey(t)
	ws, _, _ := connectAgent(t, srv, token, pubkey)
	t.Cleanup(func() { _ = ws.Close(websocket.StatusNormalClosure, "") })

	serveErr := make(chan error, 1)
	go func() { serveErr <- Serve(ctx, conn, Options{SFTP: SFTPSubsystem, AuditTimeout: time.Second}) }()
	// Let the SSH server start, then simulate Ctrl-C.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-serveErr:
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("caller cancel reported as session expiry: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the caller cancelled")
	}
}

// TestIsSessionExpired covers both routes that mean "ran out of time":
// the local deadline sentinel and the relay's own deadline/code reasons.
func TestIsSessionExpired(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"local sentinel", ErrSessionExpired, true},
		{"wrapped local sentinel", fmt.Errorf("host: serve: %w", ErrSessionExpired), true},
		{"relay ttl", &RelayCloseError{Reason: "ttl"}, true},
		// P2-4: an expired pairing code is the same "ran out of time" normal
		// end as the session TTL, not a failure.
		{"relay code expired is expiry", &RelayCloseError{Reason: "code-expired"}, true},
		{"relay agent lost is not expiry", &RelayCloseError{Reason: "agent-lost"}, false},
		{"relay shutdown is not expiry", &RelayCloseError{Reason: "relay-shutdown"}, false},
		{"unknown error", ErrConnClosed, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSessionExpired(tc.err); got != tc.want {
				t.Fatalf("IsSessionExpired(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func waitServeErr(t *testing.T, rig *secureRig) error {
	t.Helper()
	select {
	case err := <-rig.serveErr:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
		return nil
	}
}

// waitApproved blocks until the host's read loop has processed the relay's
// agent-pubkey frame. The relay writes the agent's ready frame before it
// forwards agent-pubkey to the host, so the rig is not yet approved when
// newSecureRig returns; a test that injects a close must wait for this signal
// or the close frame can reach the host first.
func waitApproved(t *testing.T, rig *secureRig) {
	t.Helper()
	select {
	case <-rig.conn.approved:
	case <-time.After(5 * time.Second):
		t.Fatal("host did not receive agent-pubkey")
	}
}

// TestHandshakeAbortedByAgentLoss covers the window between the agent using
// its token and the SSH handshake: the relay closes the session with
// "agent-lost" and the host must report a normal end, not a handshake
// failure. Closing the relay session directly is the controllable stub for
// "the agent went away"; it produces the same close frame the relay sends.
func TestHandshakeAbortedByAgentLoss(t *testing.T) {
	rig := newSecureRig(t)
	// Wait for the approval so the close lands while the SSH handshake is
	// running. Closing straight after newSecureRig can deliver the close
	// frame before agent-pubkey, which is the pre-approval ordering covered
	// by TestSessionClosedBeforeApproval, not the handshake abort here.
	waitApproved(t, rig)
	if err := rig.store.Close(rig.conn.SessionID(), "agent-lost"); err != nil {
		t.Fatalf("Close: %v", err)
	}

	err := waitServeErr(t, rig)
	if !errors.Is(err, ErrHandshakeEnded) {
		t.Fatalf("Serve = %v, want ErrHandshakeEnded", err)
	}
	if IsSessionExpired(err) {
		t.Fatalf("agent loss reported as expiry: %v", err)
	}
	if !IsSessionEnd(err) {
		t.Fatalf("agent loss not reported as a session end: %v", err)
	}
	text, known := CloseNotice(err)
	if !known || text != "运维端已断开，会话结束。" {
		t.Fatalf("CloseNotice = %q (known %v)", text, known)
	}
}

// TestSessionClosedBeforeApproval covers the other close ordering: the
// relay's close frame reaches the host before agent-pubkey does. The host is
// still inside WaitApproved, so Serve returns the relay's close error
// directly instead of the ErrHandshakeEnded wrapper; the user-facing notice
// is the same, and the two paths stay distinct. Per the exit-code policy
// agent-lost is a normal end whichever path reports it, so the pre-approval
// close is still IsSessionEnd (stdout, exit 0).
func TestSessionClosedBeforeApproval(t *testing.T) {
	st, srv := startRelay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Connect(ctx, Config{ServerURL: srv.URL})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(conn.Close)
	sess, ok := st.Get(conn.SessionID())
	if !ok {
		t.Fatal("session missing after registration")
	}
	if _, err := st.Approve(conn.SessionID(), sess.Code); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	// Close before the agent connects, so no agent-pubkey frame can precede
	// the close frame on the host connection.
	if err := st.Close(conn.SessionID(), "agent-lost"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- Serve(ctx, conn, Options{SFTP: SFTPSubsystem, AuditTimeout: time.Second})
	}()
	select {
	case err = <-serveErr:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the pre-approval close")
	}
	var closed *RelayCloseError
	if !errors.As(err, &closed) || closed.Reason != "agent-lost" {
		t.Fatalf("Serve = %v, want RelayCloseError{agent-lost}", err)
	}
	if errors.Is(err, ErrHandshakeEnded) {
		t.Fatalf("pre-approval close wrapped as a handshake abort: %v", err)
	}
	// agent-lost is a normal end wherever it fires (exit-code policy), even
	// when the close frame beats the agent's pubkey and Serve returns the
	// relay's error directly.
	if !IsSessionEnd(err) {
		t.Fatalf("pre-approval agent loss not classified as a session end: %v", err)
	}
	if IsSessionExpired(err) {
		t.Fatalf("agent loss reported as expiry: %v", err)
	}
	text, known := CloseNotice(err)
	if !known || text != "运维端已断开，会话结束。" {
		t.Fatalf("CloseNotice = %q (known %v)", text, known)
	}
}

// TestHandshakeAbortedByDeadline covers the relay's deadline teardown while
// the host is still waiting for the operator's SSH client.
func TestHandshakeAbortedByDeadline(t *testing.T) {
	rig := newSecureRigWith(t, 800*time.Millisecond, Options{SessionTTL: 10 * time.Second})

	err := waitServeErr(t, rig)
	if !errors.Is(err, ErrHandshakeEnded) {
		t.Fatalf("Serve = %v, want ErrHandshakeEnded", err)
	}
	if !IsSessionExpired(err) || !IsSessionEnd(err) {
		t.Fatalf("deadline in handshake not reported as expiry: %v", err)
	}
	text, known := CloseNotice(err)
	if !known || text != "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。" {
		t.Fatalf("CloseNotice = %q (known %v)", text, known)
	}
}

// TestHandshakeProtocolErrorStaysFailure makes sure the end detection does
// not swallow a real handshake failure: a peer that never sends an SSH
// version line keeps the diagnostic instead of being reported as a normal
// session end. The bytes are delivered — they are what the host fails on — so
// the write must report success even though the host's own teardown follows
// immediately.
func TestHandshakeProtocolErrorStaysFailure(t *testing.T) {
	rig := newSecureRig(t)
	// The server reads the client's version line first; more than the RFC's
	// 255-byte budget without a valid line fails the handshake without
	// ending the session.
	if _, err := rig.agentD.Stream().Write([]byte(strings.Repeat("A", 256))); err != nil {
		t.Fatalf("write banner: %v", err)
	}

	err := waitServeErr(t, rig)
	if errors.Is(err, ErrHandshakeEnded) || IsSessionEnd(err) || IsSessionExpired(err) {
		t.Fatalf("protocol error classified as a normal end: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "host: ssh handshake:") {
		t.Fatalf("Serve = %v, want the handshake failure", err)
	}
}

// TestHandshakeFailureClassification pins the helper without a live socket:
// a session that already ended is normal, a protocol error is not.
func TestHandshakeFailureClassification(t *testing.T) {
	deadline := time.Now().Add(time.Minute)
	conn := &Conn{}
	protocolErr := errors.New("ssh: handshake failed: no supported methods remain")
	if err := handshakeFailure(conn, context.Background(), context.Background(), deadline, protocolErr); !strings.HasPrefix(err.Error(), "host: ssh handshake:") {
		t.Fatalf("protocol failure = %v", err)
	}

	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	err := handshakeFailure(conn, expiredCtx, context.Background(), deadline, io.EOF)
	if !errors.Is(err, ErrHandshakeEnded) || !IsSessionExpired(err) {
		t.Fatalf("deadline during handshake = %v, want ErrHandshakeEnded wrapping expiry", err)
	}
}

// TestIsSessionEnd covers the handshake-abort route next to the expiry one.
func TestIsSessionEnd(t *testing.T) {
	aborted := fmt.Errorf("%w: %w", ErrHandshakeEnded, &RelayCloseError{Reason: "agent-lost"})
	abortedExpired := fmt.Errorf("%w: %w", ErrHandshakeEnded, ErrSessionExpired)
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"handshake aborted by agent loss", aborted, true},
		{"handshake aborted by expiry", abortedExpired, true},
		{"relay ttl", &RelayCloseError{Reason: "ttl"}, true},
		{"local expiry", ErrSessionExpired, true},
		// P2-6: relay-internal endings are a normal end, not a failure.
		{"relay shutdown", &RelayCloseError{Reason: "relay-shutdown"}, true},
		{"stream backpressure", &RelayCloseError{Reason: "stream-backpressure"}, true},
		{"control overflow", &RelayCloseError{Reason: "control-overflow"}, true},
		{"control send overflow", &RelayCloseError{Reason: "control-send-overflow"}, true},
		// Connection failures are not a normal end: they print on stderr with
		// exit 1 and a next-step hint.
		{"read failed is a connection failure", &RelayCloseError{Reason: "read-failed"}, false},
		{"heartbeat timeout is a connection failure", &RelayCloseError{Reason: "heartbeat-timeout"}, false},
		{"handshake protocol error", errors.New("host: ssh handshake: no supported methods"), false},
		{"relay code expired", &RelayCloseError{Reason: "code-expired"}, true},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSessionEnd(tc.err); got != tc.want {
				t.Fatalf("IsSessionEnd(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
