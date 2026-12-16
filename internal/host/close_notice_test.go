package host

import (
	"context"
	"errors"
	"fmt"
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
			name: "relay ttl",
			err:  &RelayCloseError{Reason: "ttl"},
			want: "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。",
		},
		{
			name: "local expiry",
			err:  ErrSessionExpired,
			want: "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。",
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
			err:  &RelayCloseError{Reason: "host-lost"},
			want: "host: relay closed the session: host-lost",
		},
		{
			name: "wrapped known reason is still mapped",
			err:  fmt.Errorf("host: serve: %w", &RelayCloseError{Reason: "code-expired"}),
			want: "配对码已过期，请重新运行本程序获取新配对码。",
		},
		{
			name: "wrapped unknown reason keeps the wire text",
			err:  fmt.Errorf("host: serve: %w", &RelayCloseError{Reason: "host-lost"}),
			want: "host: serve: host: relay closed the session: host-lost",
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
// the local deadline sentinel and the relay's own "ttl" reason.
func TestIsSessionExpired(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"local sentinel", ErrSessionExpired, true},
		{"wrapped local sentinel", fmt.Errorf("host: serve: %w", ErrSessionExpired), true},
		{"relay ttl", &RelayCloseError{Reason: "ttl"}, true},
		{"relay code expired is a failure", &RelayCloseError{Reason: "code-expired"}, false},
		{"relay agent lost is not expiry", &RelayCloseError{Reason: "agent-lost"}, false},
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
