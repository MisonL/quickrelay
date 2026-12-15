package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/proto"
)

type fakeFC struct {
	mu         sync.Mutex
	frames     []proto.Frame
	failWrites int
}

func (f *fakeFC) ReadFrame(ctx context.Context) (proto.Frame, error) {
	<-ctx.Done()
	return proto.Frame{}, ctx.Err()
}

func (f *fakeFC) WriteFrame(ctx context.Context, fr proto.Frame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWrites > 0 {
		f.failWrites--
		return errors.New("fake relay write failure")
	}
	f.frames = append(f.frames, fr)
	return nil
}

func (f *fakeFC) Close(reason string) error { return nil }

func (f *fakeFC) snapshot() []proto.Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]proto.Frame(nil), f.frames...)
}

func newAuditTestConn() (*Conn, *fakeFC) {
	fc := &fakeFC{}
	return &Conn{fc: fc, acks: make(chan uint64, 8), auditSeen: make(chan string, 1)}, fc
}

func decodeAudit(t *testing.T, f proto.Frame) auditFrame {
	t.Helper()
	var a auditFrame
	if err := json.Unmarshal(f.JSON, &a); err != nil {
		t.Fatalf("decode audit frame %s: %v", f.JSON, err)
	}
	return a
}

func TestAuditGateWaitsForAckBeforeExecution(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)

	type beginResult struct{ ok bool }
	beginReturned := make(chan beginResult, 1)
	go func() {
		beginReturned <- beginResult{gate.begin(context.Background(), 7, "echo audited")}
	}()

	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) != 1 || frames[0].Type != proto.FrameCmd {
		t.Fatalf("start frame not sent: %+v", frames)
	}
	start := decodeAudit(t, frames[0])
	sum := sha256.Sum256([]byte("echo audited"))
	if start.Phase != "start" || start.ID != 7 || start.Text != "echo audited" || start.TextSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("start frame = %+v", start)
	}
	select {
	case res := <-beginReturned:
		t.Fatalf("begin returned %v before the relay ack", res.ok)
	case <-time.After(50 * time.Millisecond):
	}

	gate.Ack(7)
	select {
	case res := <-beginReturned:
		if !res.ok {
			t.Fatal("begin reported failure after the relay ack")
		}
	}
	gate.result(7, 0)
	frames = fc.snapshot()
	if len(frames) != 2 {
		t.Fatalf("frames after result = %d, want 2", len(frames))
	}
	result := decodeAudit(t, frames[1])
	if result.Phase != "result" || result.ID != 7 || result.Exit != 0 {
		t.Fatalf("result frame = %+v", result)
	}
}

func TestAuditGateNoAckPausesCommands(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 40*time.Millisecond)

	if gate.begin(context.Background(), 1, "touch /tmp/must-not-run") {
		t.Fatal("begin allowed execution without an ack")
	}
	if gate.begin(context.Background(), 2, "echo blocked") {
		t.Fatal("gate accepted a second command after the ack timeout")
	}
	if !gate.paused {
		t.Fatal("gate should stay paused after an ack timeout")
	}
	if gate.begin(context.Background(), 3, "echo still blocked") {
		t.Fatal("paused gate accepted a new command")
	}

	// A late ack proves the relay channel recovered and unpauses the gate.
	gate.Ack(1)
	acked := make(chan struct{})
	go func() {
		time.Sleep(10 * time.Millisecond)
		gate.Ack(4)
		close(acked)
	}()
	if !gate.begin(context.Background(), 4, "echo resumed") {
		t.Fatal("gate did not resume after a late ack")
	}
	<-acked
}

func TestAuditGateWriteFailurePauses(t *testing.T) {
	conn, fc := newAuditTestConn()
	fc.failWrites = 1
	gate := newAuditGate(conn, 50*time.Millisecond)

	if gate.begin(context.Background(), 1, "echo nope") {
		t.Fatal("begin succeeded although the start frame could not be sent")
	}
	if !gate.paused {
		t.Fatal("gate should pause after a write failure")
	}
	if gate.begin(context.Background(), 2, "echo nope") {
		t.Fatal("paused gate accepted a command")
	}
}

func TestAuditResultRetriesOnce(t *testing.T) {
	conn, fc := newAuditTestConn()
	fc.failWrites = 1
	gate := newAuditGate(conn, time.Second)

	gate.result(9, 4)
	frames := fc.snapshot()
	if len(frames) != 1 {
		t.Fatalf("result retry produced %d frames, want 1 successful write", len(frames))
	}
	result := decodeAudit(t, frames[0])
	if result.Phase != "result" || result.ID != 9 || result.Exit != 4 {
		t.Fatalf("result frame = %+v", result)
	}
}

func TestAuditGatePausesAfterCmdError(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)

	conn.mu.Lock()
	conn.auditFail = true
	conn.mu.Unlock()
	if gate.begin(context.Background(), 1, "echo blocked") {
		t.Fatal("gate accepted a command after cmd-error")
	}
	if len(fc.snapshot()) != 0 {
		t.Fatal("gate wrote a start frame although the relay reported audit failure")
	}

	// A cmd-error arriving while a start is awaiting its ack aborts the wait.
	conn2, fc2 := newAuditTestConn()
	gate2 := newAuditGate(conn2, 5*time.Second)
	done := make(chan bool, 1)
	go func() { done <- gate2.begin(context.Background(), 2, "echo blocked") }()
	deadline := time.Now().Add(time.Second)
	for len(fc2.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc2.snapshot()) == 0 {
		t.Fatal("start frame was never sent")
	}
	select {
	case conn2.auditSeen <- "audit-unavailable":
	default: // the gate already consumed it
	}
	select {
	case ok := <-done:
		if ok {
			t.Fatal("begin succeeded despite cmd-error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("begin did not abort after cmd-error")
	}
	// A late ack must not resume a gate stopped by cmd-error.
	gate2.Ack(2)
	if gate2.begin(context.Background(), 3, "echo blocked") {
		t.Fatal("gate resumed after a cmd-error")
	}
}

func TestAuditRunAcksPumpsRelayAcks(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gate.RunAcks(ctx)

	done := make(chan bool, 1)
	go func() { done <- gate.begin(context.Background(), 5, "echo acked") }()
	time.Sleep(20 * time.Millisecond)
	conn.acks <- 5
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("begin failed despite an ack on the relay channel")
		}
	case <-time.After(time.Second):
		t.Fatal("RunAcks did not deliver the acknowledgement")
	}
}
