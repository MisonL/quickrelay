package host

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

// scriptedServeFC drives a Serve-level host connection from a test: inbound
// frames are scripted by the test and outbound frames are recorded.
type scriptedServeFC struct {
	in     chan proto.Frame
	writes chan proto.Frame

	closeOnce sync.Once
	closed    chan struct{}
}

func newScriptedServeFC() *scriptedServeFC {
	return &scriptedServeFC{
		in:     make(chan proto.Frame, 8),
		writes: make(chan proto.Frame, 16),
		closed: make(chan struct{}),
	}
}

func (f *scriptedServeFC) ReadFrame(ctx context.Context) (proto.Frame, error) {
	select {
	case fr := <-f.in:
		return fr, nil
	case <-f.closed:
		return proto.Frame{}, io.EOF
	case <-ctx.Done():
		return proto.Frame{}, ctx.Err()
	}
}

func (f *scriptedServeFC) WriteFrame(ctx context.Context, fr proto.Frame) error {
	select {
	case f.writes <- fr:
		return nil
	case <-f.closed:
		return io.EOF
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *scriptedServeFC) Close(string) error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

// newScriptedServeConn builds a Conn whose relay side is scripted by the test.
// The host read loop runs, so agent-pubkey approval behaves as it does over a
// real connection.
func newScriptedServeConn(t *testing.T) (*Conn, *scriptedServeFC) {
	t.Helper()
	fc := newScriptedServeFC()
	signer, pubkey := newAgentKey(t)
	ctx, cancel := context.WithCancel(context.Background())
	conn := &Conn{
		fc:           fc,
		dispatch:     proto.NewDispatch(fc),
		ctx:          ctx,
		cancel:       cancel,
		signer:       signer,
		hostPubkey:   pubkey,
		acks:         make(chan Ack, 8),
		approved:     make(chan struct{}),
		done:         make(chan struct{}),
		auditSeen:    make(chan string, 1),
		auditRefused: make(chan struct{}, 1),
	}
	go conn.readLoop()
	t.Cleanup(func() {
		cancel()
		_ = fc.Close("")
		_ = conn.dispatch.Close()
	})
	return conn, fc
}

// TestServeBuffersDataUntilApproval locks the ordering rule behind the relay's
// asynchronous agent-pubkey hand-off: the relay may forward a binary frame
// before the host has processed agent-pubkey, and the bytes must wait in the
// Dispatch stream queue instead of being consumed. Serve only starts the SSH
// server after WaitApproved returns, so a frame that beats agent-pubkey is
// buffered and read in wire order once the handshake begins.
func TestServeBuffersDataUntilApproval(t *testing.T) {
	conn, fc := newScriptedServeConn(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- Serve(ctx, conn, Options{SFTP: SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()

	// A whole garbage version line arrives before agent-pubkey.
	garbage := bytes.Repeat([]byte("A"), 256)
	fc.in <- proto.Frame{Type: proto.FrameData, Binary: garbage}

	// Nothing may consume it yet: an unapproved host must not begin the SSH
	// handshake or echo the version banner.
	select {
	case fr := <-fc.writes:
		t.Fatalf("host wrote %+v before approval, want no SSH traffic", fr)
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned before approval: %v", err)
	default:
	}

	// Approval unblocks the handshake. The SSH server writes its banner first
	// and then reads the buffered frame.
	approval, _ := json.Marshal(approvalPayload{
		Pubkey:   conn.HostPubkey(),
		Deadline: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	})
	fc.in <- proto.Frame{Type: proto.FrameAgentPubkey, JSON: approval}

	var banner proto.Frame
	select {
	case banner = <-fc.writes:
	case <-time.After(5 * time.Second):
		t.Fatal("host did not start the SSH handshake after approval")
	}
	if banner.Type != proto.FrameData || !bytes.HasPrefix(banner.Binary, []byte("SSH-2.0-")) {
		t.Fatalf("first frame after approval = %+v, want the SSH version banner", banner)
	}

	select {
	case err := <-serveErr:
		if !strings.HasPrefix(err.Error(), "host: ssh handshake:") || !strings.Contains(err.Error(), "version") {
			t.Fatalf("Serve = %v, want the version-line handshake failure from the buffered frame", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not consume the buffered frame after approval")
	}
}
