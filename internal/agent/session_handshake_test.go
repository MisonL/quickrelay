package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/relay"
)

// signalingConn closes used on the first Read or Write so tests can wait
// until the handshake is actually blocked on the stream before acting.
type signalingConn struct {
	net.Conn
	once sync.Once
	used chan struct{}
}

func (c *signalingConn) signal() { c.once.Do(func() { close(c.used) }) }

func (c *signalingConn) Read(p []byte) (int, error) {
	c.signal()
	return c.Conn.Read(p)
}

func (c *signalingConn) Write(p []byte) (int, error) {
	c.signal()
	return c.Conn.Write(p)
}

// TestSSHHandshakeTimesOutOnStalledPeer pins the handshake deadline: a peer
// that accepts the stream but never sends its SSH banner must not block the
// handshake forever. Before the fix ssh.NewClientConn had no deadline (the
// old ClientConfig.Timeout only covered ssh.Dial's TCP dial), so a silent
// host hung Connect indefinitely.
func TestSSHHandshakeTimesOutOnStalledPeer(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	// The server side never reads or writes: the handshake stalls on the
	// version exchange.
	cfg := &ssh.ClientConfig{
		User:            "quickrelay-agent",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	start := time.Now()
	_, _, _, err := sshHandshake(context.Background(), client, cfg, "quickrelay", 100*time.Millisecond)
	if err == nil {
		t.Fatal("sshHandshake succeeded against a peer that never answered")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("sshHandshake took %v to give up, want about 100ms", elapsed)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("sshHandshake error = %v, want a deadline error", err)
	}
}

// TestConnectStopsWaitingWhenTheHostNeverAnswersHandshake pins the fix at the
// Connect level: a host that registers, keeps the relay connection open and
// then never runs its SSH server must not hang the agent. The handshake gives
// up on the caller's deadline instead of blocking forever on the stream.
func TestConnectStopsWaitingWhenTheHostNeverAnswersHandshake(t *testing.T) {
	st := relay.NewStore(relay.Config{SessionTTL: time.Minute, TokenTTL: time.Minute, RegisterBurst: 100})
	mux := relay.NewHandler(st, ackAudit{})
	srv := httptest.NewServer(mux)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); srv.Close(); st.Stop() })

	_, hostPubkey := rawHostKey(t)
	dialCtx, cancelDial := context.WithTimeout(ctx, 3*time.Second)
	defer cancelDial()
	ws, _, err := websocket.Dial(dialCtx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/host", nil)
	if err != nil {
		t.Fatalf("raw host dial: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	fc := proto.NewFrameConn(ws)
	dispatch := proto.NewDispatch(fc)
	hello, _ := json.Marshal(map[string]string{
		"hostname": "quiet-host", "os": "windows", "arch": "amd64", "version": "test", "host_pubkey": hostPubkey,
	})
	if err := fc.WriteFrame(ctx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		t.Fatalf("raw hello: %v", err)
	}
	f, err := dispatch.ReadControl(ctx)
	if err != nil || f.Type != proto.FrameRegistered {
		t.Fatalf("raw registered frame type = %q, err %v", f.Type, err)
	}
	var reg struct {
		Code      string `json:"code"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(f.JSON, &reg); err != nil {
		t.Fatalf("decode registered: %v", err)
	}
	token, err := st.Approve(reg.SessionID, reg.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// Drain control frames so the relay sees a live host, but never start the
	// SSH server: nothing ever answers the agent's banner.
	go func() {
		for {
			if _, err := dispatch.ReadControl(ctx); err != nil {
				return
			}
		}
	}()

	connectCtx, cancelConnect := context.WithTimeout(ctx, time.Second)
	defer cancelConnect()
	start := time.Now()
	_, err = Connect(connectCtx, srv.URL+"/#token="+token)
	if err == nil {
		t.Fatal("Connect succeeded against a host that never answered the handshake")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Connect error = %v, want a deadline error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Connect took %v to give up, want about the 1s deadline", elapsed)
	}
}

// TestSSHHandshakeAbortsOnCancel pins the ctx path: cancelling the context
// while the handshake is blocked on the stream wakes it and reports
// ctx.Err() instead of waiting for the timeout.
func TestSSHHandshakeAbortsOnCancel(t *testing.T) {
	rawClient, server := net.Pipe()
	defer server.Close()
	client := &signalingConn{Conn: rawClient, used: make(chan struct{})}
	cfg := &ssh.ClientConfig{
		User:            "quickrelay-agent",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, _, _, err := sshHandshake(ctx, client, cfg, "quickrelay", time.Minute)
		done <- err
	}()

	select {
	case <-client.used:
	case <-time.After(5 * time.Second):
		t.Fatal("handshake never touched the stream")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("sshHandshake error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sshHandshake did not return after the context was cancelled")
	}
}
