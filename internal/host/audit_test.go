package host

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/MisonL/quickrelay/internal/proto"
)

type fakeFC struct {
	mu         sync.Mutex
	frames     []proto.Frame
	failWrites int
	// gate, when armed by armSnapshotGate, turns the next snapshot() call
	// made from the arming goroutine into a one-shot barrier: that call
	// returns only after a frame written since the arming has landed, or
	// after the fallback window elapsed. It stages the schedule where a
	// concurrently launched write lands while the caller is still sampling
	// its frame baseline, without a fixed sleep.
	gate *frameGate
}

// frameGate is the one-shot snapshot barrier created by armSnapshotGate.
type frameGate struct {
	armedOn     int64         // goroutine allowed to consume the barrier
	landed      chan struct{} // closed by the first append after arming
	fallback    time.Duration // upper bound the consuming snapshot may block
	landedClose bool          // guards close(landed) against a second append
	consumed    bool          // the arming goroutine's snapshot took the barrier
}

// armSnapshotGate arms the one-shot write barrier with the given fallback.
// Only the arming goroutine's next snapshot() consumes it, so a background
// auto-ack pump polling from another goroutine can never drain it. Arming
// twice without a consuming call panics instead of silently orphaning the
// first barrier.
func (f *fakeFC) armSnapshotGate(fallback time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gate != nil {
		panic("fakeFC snapshot gate already armed")
	}
	f.gate = &frameGate{armedOn: currentGoroutineID(), landed: make(chan struct{}), fallback: fallback}
}

// currentGoroutineID identifies the calling goroutine; the barrier uses it so
// only the arming goroutine's snapshot() can consume the armed gate.
func currentGoroutineID() int64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	// "goroutine 12345 [running]:"
	rest := strings.TrimPrefix(string(buf[:n]), "goroutine ")
	id, err := strconv.ParseInt(strings.Fields(rest)[0], 10, 64)
	if err != nil {
		panic("fakeFC: cannot parse goroutine id: " + err.Error())
	}
	return id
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
	if g := f.gate; g != nil && !g.landedClose {
		g.landedClose = true
		close(g.landed)
	}
	return nil
}

func (f *fakeFC) Close(reason string) error { return nil }

func (f *fakeFC) snapshot() []proto.Frame {
	f.mu.Lock()
	var g *frameGate
	if gate := f.gate; gate != nil && !gate.consumed && gate.armedOn == currentGoroutineID() {
		// Consume without detaching: WriteFrame keeps signalling landed while
		// this call waits, so a frame appended during the wait releases it
		// immediately instead of running out the fallback.
		gate.consumed = true
		g = gate
	}
	f.mu.Unlock()
	if g != nil {
		// Outside the lock: frames appended during the wait must be visible
		// to the count below, which is the point of the barrier. A write that
		// lands while this call waits releases it at once; with no writer
		// pending the fallback is the only release.
		select {
		case <-g.landed:
		case <-time.After(g.fallback):
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if g != nil && f.gate == g {
		f.gate = nil
	}
	return append([]proto.Frame(nil), f.frames...)
}

func newAuditTestConn() (*Conn, *fakeFC) {
	fc := &fakeFC{}
	return &Conn{
		fc:        fc,
		acks:      make(chan Ack, 8),
		auditSeen: make(chan string, 1),
		// These gate tests model the two-phase ack protocol against a relay
		// that understands the file audit family. A new host connected to a
		// new relay behaves exactly as before this feature, so the file gate
		// is enabled. The negotiation-refusal path has its own tests that
		// build a Conn with fileAuditOK=false.
		fileAuditOK: true,
	}, fc
}

func decodeAudit(t *testing.T, f proto.Frame) auditFrame {
	t.Helper()
	var a auditFrame
	if err := json.Unmarshal(f.JSON, &a); err != nil {
		// f.JSON is a host-built audit frame (kind/phase/dir/path/status);
		// the relay's registered payload, the only frame that carries the
		// pairing code, never flows through the host auditor.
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

	gate.Ack(7, "start")
	select {
	case res := <-beginReturned:
		if !res.ok {
			t.Fatal("begin reported failure after the relay ack")
		}
	}
	resultDone := make(chan bool, 1)
	go func() { resultDone <- gate.result(context.Background(), 7, 0) }()
	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames = fc.snapshot()
	if len(frames) != 2 {
		t.Fatalf("frames after result = %d, want 2", len(frames))
	}
	result := decodeAudit(t, frames[1])
	if result.Phase != "result" || result.ID != 7 || result.Exit != 0 {
		t.Fatalf("result frame = %+v", result)
	}
	select {
	case ok := <-resultDone:
		t.Fatalf("result returned %v before the relay acked the result", ok)
	default:
	}
	gate.Ack(7, "result")
	if ok := <-resultDone; !ok {
		t.Fatal("result reported failure after its ack")
	}
}

// waitForAuditFrames polls the fake relay writer until want frames match pred
// (or fails after a bounded wait) and returns all frames that matched.
func waitForAuditFrames(t *testing.T, fc *fakeFC, want int, pred func(auditFrame) bool) []auditFrame {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var matched []auditFrame
		for _, f := range fc.snapshot() {
			if f.Type != proto.FrameCmd {
				continue
			}
			a := decodeAudit(t, f)
			if pred(a) {
				matched = append(matched, a)
			}
		}
		if len(matched) >= want {
			return matched
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited for %d frames matching the predicate, saw %d", want, len(matched))
		}
		time.Sleep(time.Millisecond)
	}
}

func isResultFor(kind string, id uint64) func(auditFrame) bool {
	return func(a auditFrame) bool {
		return a.Kind == kind && a.Phase == "result" && a.ID == id
	}
}

// TestAuditGateLateStartAckSettlesAsUnknown pins the item 225/1 contract: a
// start ack that arrives after the host aborted its begin proves the record is
// durable on the relay. The ack must still clear the soft pause, and the gate
// must settle the relay's in-flight record with one unknown result carrying the
// fixed late-ack reason, so the audit page stops showing the record as running
// and the per-session pending slot frees without waiting for the close sweep.
func TestAuditGateLateStartAckSettlesAsUnknown(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gate.RunAcks(ctx)

	if gate.begin(ctx, 1, "touch /tmp/must-not-run") {
		t.Fatal("begin allowed execution without an ack")
	}
	if gate.begin(ctx, 2, "echo blocked") {
		t.Fatal("gate accepted a second command after the ack timeout")
	}
	if !gate.paused {
		t.Fatal("gate should stay paused after an ack timeout")
	}
	if gate.begin(ctx, 3, "echo still blocked") {
		t.Fatal("paused gate accepted a new command")
	}

	// The late start ack proves the relay channel recovered and unpauses the
	// gate; it also proves the start record landed, so it must settle it.
	conn.acks <- Ack{Kind: "command", ID: 1, Phase: "start"}
	settled := waitForAuditFrames(t, fc, 1, isResultFor("command", 1))
	got := settled[0]
	if got.Status != "unknown" || got.Reason != "审计确认迟到，操作未执行" {
		t.Fatalf("late-ack settle frame = %+v, want status unknown with the fixed reason", got)
	}
	conn.acks <- Ack{Kind: "command", ID: 1, Phase: "result"}

	// A duplicate ack for the same start must not settle it a second time.
	conn.acks <- Ack{Kind: "command", ID: 1, Phase: "start"}
	// An ack for an id the gate never tracked must not settle anything either.
	conn.acks <- Ack{Kind: "command", ID: 99, Phase: "start"}
	time.Sleep(100 * time.Millisecond)
	if n := len(waitForAuditFrames(t, fc, 1, isResultFor("command", 1))); n != 1 {
		t.Fatalf("late-ack settle frames = %d, want exactly 1", n)
	}
	for _, f := range fc.snapshot() {
		if f.Type == proto.FrameCmd {
			if a := decodeAudit(t, f); a.ID == 99 {
				t.Fatalf("gate settled an id it never tracked: %+v", a)
			}
		}
	}

	// The gate resumes for later work once the late ack landed.
	acked := make(chan struct{})
	go func() {
		deadline := time.Now().Add(time.Second)
		for len(fc.snapshot()) < 3 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		conn.acks <- Ack{Kind: "command", ID: 4, Phase: "start"}
		close(acked)
	}()
	if !gate.begin(ctx, 4, "echo resumed") {
		t.Fatal("gate did not resume after a late ack")
	}
	<-acked
	conn.acks <- Ack{Kind: "command", ID: 4, Phase: "result"}
}

// TestAuditGateLateFileAckSettlesUnknown covers both file kinds: a content
// transfer (dir push) and a destructive FileCmd (dir remove). The settle frame
// carries the start frame's dir/path so the result line reconciles on its own,
// and it carries no bytes or sha because the transfer never ran.
func TestAuditGateLateFileAckSettlesUnknown(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gate.RunAcks(ctx)

	if _, err := gate.BeginFile(ctx, "push", "/srv/late.bin"); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("BeginFile without ack = %v, want the audit outage sentinel", err)
	}
	conn.acks <- Ack{Kind: "file", ID: 1, Phase: "start"}
	settled := waitForAuditFrames(t, fc, 1, isResultFor("file", 1))
	got := settled[0]
	if got.Dir != "push" || got.Path != "/srv/late.bin" || got.Status != "unknown" ||
		got.Reason != "审计确认迟到，操作未执行" || got.Bytes != 0 || got.SHA256 != "" {
		t.Fatalf("late file-ack settle frame = %+v", got)
	}
	conn.acks <- Ack{Kind: "file", ID: 1, Phase: "result"}
	gate.mu.Lock()
	paused := gate.paused
	gate.mu.Unlock()
	if paused {
		t.Fatal("gate stayed paused after the late ack and its settle result")
	}

	// The FileCmd shape settles the same way, carrying the op in dir.
	if _, err := gate.BeginFileCmd(ctx, "remove", "/srv/gone", ""); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("BeginFileCmd without ack = %v", err)
	}
	conn.acks <- Ack{Kind: "file", ID: 2, Phase: "start"}
	settled = waitForAuditFrames(t, fc, 1, isResultFor("file", 2))
	if got := settled[0]; got.Dir != "remove" || got.Path != "/srv/gone" || got.Status != "unknown" {
		t.Fatalf("late FileCmd-ack settle frame = %+v", got)
	}
	conn.acks <- Ack{Kind: "file", ID: 2, Phase: "result"}
}

// TestAuditGateAckedStartDoesNotSettle guards the other side of the contract:
// a start whose ack was processed normally means the host executes the work,
// so neither a duplicate start ack nor an ack for an id the gate never saw may
// write a settle result - the record's outcome must come from the host's own
// result path only.
func TestAuditGateAckedStartDoesNotSettle(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gate.RunAcks(ctx)

	done := make(chan bool, 1)
	go func() { done <- gate.begin(ctx, 7, "echo running") }()
	waitForAuditFrames(t, fc, 1, func(a auditFrame) bool {
		return a.Kind == "command" && a.Phase == "start" && a.ID == 7
	})
	conn.acks <- Ack{Kind: "command", ID: 7, Phase: "start"}
	if !<-done {
		t.Fatal("begin failed although its ack arrived in time")
	}

	conn.acks <- Ack{Kind: "command", ID: 7, Phase: "start"}
	conn.acks <- Ack{Kind: "command", ID: 99, Phase: "start"}
	time.Sleep(150 * time.Millisecond)
	for _, f := range fc.snapshot() {
		if f.Type != proto.FrameCmd {
			continue
		}
		if a := decodeAudit(t, f); a.Phase == "result" {
			t.Fatalf("a duplicate or untracked start ack wrote a settle result: %+v", a)
		}
	}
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

	done := make(chan bool, 1)
	go func() { done <- gate.result(context.Background(), 9, 4) }()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) != 1 {
		t.Fatalf("result retry produced %d frames, want 1 successful write", len(frames))
	}
	result := decodeAudit(t, frames[0])
	if result.Phase != "result" || result.ID != 9 || result.Exit != 4 {
		t.Fatalf("result frame = %+v", result)
	}
	gate.Ack(9, "result")
	if ok := <-done; !ok {
		t.Fatal("result reported failure after its ack")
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
	gate2.Ack(2, "start")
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
	conn.acks <- Ack{ID: 5, Phase: "start"}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("begin failed despite an ack on the relay channel")
		}
	case <-time.After(time.Second):
		t.Fatal("RunAcks did not deliver the acknowledgement")
	}
}

// pendingResultFor records an unconfirmed result without a live result wait,
// simulating an ack that is still in flight (or never arrives) without the
// result handler's own timeout firing first.
func pendingResultFor(gate *auditGate, kind string, id uint64) {
	gate.mu.Lock()
	gate.pendingResults[ackKey{kind, id}] = make(chan struct{}, 1)
	gate.mu.Unlock()
}

// countStacksWith counts goroutines whose stack block contains every frame.
// Stack scoping keeps a count immune to unrelated goroutines starting or
// exiting around it, which a global goroutine count cannot promise.
func countStacksWith(frames ...string) int {
	buf := make([]byte, 256<<10)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			count := 0
			for _, block := range strings.Split(string(buf[:n]), "\n\n") {
				matched := true
				for _, frame := range frames {
					if !strings.Contains(block, frame) {
						matched = false
						break
					}
				}
				if matched {
					count++
				}
			}
			return count
		}
		buf = make([]byte, 2*len(buf))
	}
}

// parkedWaiters reports how many goroutines are blocked in admitStart on the
// gate's condition variable. Wake tests use it as a barrier so they trigger the
// event only once the waiter is really parked; a fixed sleep can silently pass
// before the waiter starts, which would make the test vacuous under load.
func parkedWaiters() int {
	return countStacksWith("auditGate).admitStart", "Cond).Wait")
}

// gateWaitGoroutines counts goroutines still inside the admission wait: the
// waiter itself and the watcher closure started alongside it.
func gateWaitGoroutines() int {
	return countStacksWith("auditGate).admitStart")
}

// waitParked blocks until want goroutines are parked in the admission wait, so
// a wake test cannot pass before its waiter actually waits.
func waitParked(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for parkedWaiters() < want {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d starts parked in the admission wait", parkedWaiters(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAuditResultBackpressure(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 2*time.Second)

	done := make(chan bool, 1)
	go func() { done <- gate.begin(context.Background(), 1, "echo first") }()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	gate.Ack(1, "start")
	if ok := <-done; !ok {
		t.Fatal("first command was not admitted")
	}

	resultDone := make(chan bool, 1)
	go func() { resultDone <- gate.result(context.Background(), 1, 0) }()
	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	// The next command must wait for the result ack instead of being refused.
	secondDone := make(chan bool, 1)
	go func() { secondDone <- gate.begin(context.Background(), 2, "echo second") }()
	waitParked(t, 1)
	select {
	case ok := <-secondDone:
		t.Fatalf("gate returned %v while the previous result was unacknowledged", ok)
	default:
	}
	if frames := fc.snapshot(); len(frames) != 2 {
		t.Fatalf("start frame sent before the result ack: %d frames", len(frames))
	}

	gate.Ack(1, "result")
	if ok := <-resultDone; !ok {
		t.Fatal("result was not acknowledged")
	}
	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) != 3 {
		t.Fatalf("frames after the result ack = %d, want 3", len(frames))
	}
	if start := decodeAudit(t, frames[2]); start.Phase != "start" || start.ID != 2 {
		t.Fatalf("second start frame = %+v", start)
	}
	gate.Ack(2, "start")
	if ok := <-secondDone; !ok {
		t.Fatal("gate did not admit the next command after the result ack")
	}
}

func TestAuditResultWriteFailurePauses(t *testing.T) {
	conn, fc := newAuditTestConn()
	fc.failWrites = 2 // both result write attempts fail
	gate := newAuditGate(conn, time.Second)

	if gate.result(context.Background(), 9, 0) {
		t.Fatal("result reported success although every write failed")
	}
	if !gate.paused || !gate.hardPaused {
		t.Fatal("gate should be hard-paused after a result write failure")
	}
	if gate.begin(context.Background(), 10, "echo blocked") {
		t.Fatal("paused gate admitted a command")
	}
}

func TestAuditGateSurfacesTimeouts(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 20*time.Millisecond)
	var mu sync.Mutex
	var notices []string
	gate.onPause = func(reason string) {
		mu.Lock()
		notices = append(notices, reason)
		mu.Unlock()
	}
	if gate.begin(context.Background(), 1, "echo timeout") {
		t.Fatal("begin succeeded without a relay ack")
	}
	mu.Lock()
	got := len(notices)
	mu.Unlock()
	if got == 0 {
		t.Fatal("start ack timeout produced no local notice")
	}

	gate2 := newAuditGate(conn, 20*time.Millisecond)
	gate2.onPause = func(reason string) {
		mu.Lock()
		notices = append(notices, reason)
		mu.Unlock()
	}
	if gate2.result(context.Background(), 2, 0) {
		t.Fatal("result succeeded without a relay ack")
	}
	mu.Lock()
	got = len(notices)
	mu.Unlock()
	if got < 2 {
		t.Fatal("result ack timeout produced no hard-pause notice")
	}
}

type fileBegin struct {
	id  uint64
	err error
}

func TestAuditFileGateWaitsForAck(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)

	begun := make(chan fileBegin, 1)
	go func() {
		id, err := gate.BeginFile(context.Background(), "push", "/srv/data.bin")
		begun <- fileBegin{id: id, err: err}
	}()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) != 1 || frames[0].Type != proto.FrameCmd {
		t.Fatalf("file start frame not sent: %+v", frames)
	}
	start := decodeAudit(t, frames[0])
	if start.Kind != auditKindFile || start.Phase != "start" || start.ID == 0 || start.Dir != "push" || start.Path != "/srv/data.bin" {
		t.Fatalf("file start frame = %+v", start)
	}
	if start.Text != "" || start.Bytes != 0 {
		t.Fatalf("file start frame carries command fields: %+v", start)
	}
	select {
	case res := <-begun:
		t.Fatalf("BeginFile returned %+v before the relay ack", res)
	case <-time.After(30 * time.Millisecond):
	}
	gate.ack(context.Background(), auditKindFile, start.ID, "start")
	res := <-begun
	if res.err != nil || res.id != start.ID {
		t.Fatalf("BeginFile = %+v after ack, want id %d and no error", res, start.ID)
	}

	finished := make(chan bool, 1)
	go func() {
		finished <- gate.FinishFile(context.Background(), res.id, "push", "/srv/data.bin", 42, "abc123", "", "completed", "")
	}()
	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames = fc.snapshot()
	if len(frames) != 2 {
		t.Fatalf("frames after file result = %d, want 2", len(frames))
	}
	result := decodeAudit(t, frames[1])
	if result.Kind != auditKindFile || result.Phase != "result" || result.ID != res.id ||
		result.Bytes != 42 || result.SHA256 != "abc123" || result.Status != "completed" || result.Dir != "push" || result.Path != "/srv/data.bin" {
		t.Fatalf("file result frame = %+v", result)
	}
	select {
	case ok := <-finished:
		t.Fatalf("FinishFile returned %v before the relay acked the result", ok)
	default:
	}
	gate.ack(context.Background(), auditKindFile, res.id, "result")
	if ok := <-finished; !ok {
		t.Fatal("FinishFile reported failure after its ack")
	}
}

func TestAuditFileGateNoAckPausesTransfersAndCommands(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Millisecond)
	if id, err := gate.BeginFile(context.Background(), "pull", "/srv/blocked"); err == nil || id != 0 {
		t.Fatalf("BeginFile = %d,%v without an ack, want refusal", id, err)
	} else if !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("BeginFile error = %v, want errAuditUnavailable", err)
	}
	if !gate.paused {
		t.Fatal("gate should pause after a file start ack timeout")
	}
	if _, err := gate.BeginFile(context.Background(), "pull", "/srv/again"); err == nil {
		t.Fatal("paused gate admitted another file transfer")
	}
	if gate.begin(context.Background(), 1, "echo blocked") {
		t.Fatal("paused gate admitted a command")
	}
	if gate.FinishFile(context.Background(), 1, "pull", "/srv/blocked", 0, "", "", "completed", "") {
		t.Fatal("FinishFile succeeded without an ack")
	}
	if !gate.hardPaused {
		t.Fatal("failed file result should hard-pause the gate")
	}
}

func TestAuditGateDistinguishesBackpressureFromUnavailable(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 40*time.Millisecond)

	// Hold the gate in the "previous result unconfirmed" state with an ack
	// that never arrives: the bounded wait must time out, and both commands
	// and transfers must name the wait rather than an outage.
	pendingResultFor(gate, auditKindCommand, 1)
	if _, err := gate.BeginFile(context.Background(), "push", "/srv/x"); !errors.Is(err, errAuditBackpressure) {
		t.Fatalf("BeginFile error = %v, want errAuditBackpressure", err)
	}
	if err := gate.startCommand(context.Background(), 2, "echo hi"); !errors.Is(err, errAuditBackpressure) {
		t.Fatalf("startCommand error = %v, want errAuditBackpressure", err)
	}
	if gate.paused {
		t.Fatal("a backpressure wait timeout must not pause the session")
	}

	// A hard pause or failed ack is an outage, not backpressure.
	conn2, _ := newAuditTestConn()
	conn2.mu.Lock()
	conn2.auditFail = true
	conn2.mu.Unlock()
	gate2 := newAuditGate(conn2, time.Second)
	if _, err := gate2.BeginFile(context.Background(), "push", "/srv/x"); !errors.Is(err, errAuditUnavailable) {
		t.Fatalf("BeginFile after audit failure error = %v, want errAuditUnavailable", err)
	}
}

// TestAuditBeginWaitsForInFlightResultAck pins the fix for the 81.4 field
// report: a start arriving while the previous result's ack is still in flight
// must wait for that ack and then proceed, not refuse the work.
func TestAuditBeginWaitsForInFlightResultAck(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 2*time.Second)
	pendingResultFor(gate, auditKindCommand, 1)

	begun := make(chan error, 1)
	go func() { begun <- gate.startCommand(context.Background(), 2, "echo next") }()
	waitParked(t, 1)
	select {
	case err := <-begun:
		t.Fatalf("start returned %v while the previous result ack was in flight", err)
	default:
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Fatalf("start frame sent before the previous result was confirmed: %+v", frames)
	}

	gate.ack(context.Background(), auditKindCommand, 1, "result")
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) != 1 {
		t.Fatalf("frames after the result ack = %d, want the start frame", len(frames))
	}
	if start := decodeAudit(t, frames[0]); start.Phase != "start" || start.ID != 2 {
		t.Fatalf("start frame = %+v", start)
	}
	gate.Ack(2, "start")
	select {
	case err := <-begun:
		if err != nil {
			t.Fatalf("start reported %v after its ack", err)
		}
	case <-time.After(time.Second):
		t.Fatal("start did not return after its ack")
	}
}

// TestAuditBeginBackpressureTimeoutRejects checks that an ack that never
// arrives still refuses the work after the audit timeout, and that the refusal
// leaves the session usable.
func TestAuditBeginBackpressureTimeoutRejects(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 60*time.Millisecond)
	pendingResultFor(gate, auditKindFile, 5)

	start := time.Now()
	err := gate.startCommand(context.Background(), 6, "echo blocked")
	elapsed := time.Since(start)
	if !errors.Is(err, errAuditBackpressure) {
		t.Fatalf("start error = %v, want errAuditBackpressure", err)
	}
	if want := "上一条审计结果在 60ms 内未落盘确认"; err.Error() != want {
		t.Fatalf("start error text = %q, want %q", err.Error(), want)
	}
	if elapsed < gate.timeout {
		t.Fatalf("start refused after %v, want a wait of at least %v", elapsed, gate.timeout)
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Fatalf("start frame sent without the previous result confirmed: %+v", frames)
	}
	if gate.paused || gate.hardPaused {
		t.Fatal("a backpressure wait timeout must not pause the session")
	}
}

// TestAuditBeginWaitCancelsWithSession checks that ending the session context
// interrupts the wait immediately instead of sitting out the audit timeout.
func TestAuditBeginWaitCancelsWithSession(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)
	pendingResultFor(gate, auditKindCommand, 1)

	ctx, cancel := context.WithCancel(context.Background())
	begun := make(chan error, 1)
	go func() { begun <- gate.startCommand(ctx, 2, "echo next") }()
	waitParked(t, 1)
	cancel()
	select {
	case err := <-begun:
		if !errors.Is(err, errAuditUnavailable) {
			t.Fatalf("start error = %v, want errAuditUnavailable after the session ended", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("start wait did not return when the session context ended")
	}
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Fatalf("start frame sent after the session ended: %+v", frames)
	}
}

// TestAuditWaitWakesAllWaiters checks that one result ack wakes every start
// waiting on it, not just one: with a Signal instead of a Broadcast the second
// waiter is starved until its own backpressure timeout.
func TestAuditWaitWakesAllWaiters(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 2*time.Second)
	pendingResultFor(gate, auditKindCommand, 1)

	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() { first <- gate.startCommand(context.Background(), 2, "echo first") }()
	go func() { second <- gate.startCommand(context.Background(), 3, "echo second") }()

	// Both starts must be parked behind the unconfirmed result.
	waitParked(t, 2)
	if frames := fc.snapshot(); len(frames) != 0 {
		t.Fatalf("start frames sent before the result ack: %+v", frames)
	}

	gate.ack(context.Background(), auditKindCommand, 1, "result")
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) != 2 {
		t.Fatalf("start frames after the result ack = %d, want 2", len(frames))
	}
	sent := map[uint64]bool{}
	for _, fr := range frames {
		start := decodeAudit(t, fr)
		if start.Phase != "start" {
			t.Fatalf("frame %+v is not a start", start)
		}
		sent[start.ID] = true
		gate.Ack(start.ID, "start")
	}
	if !sent[2] || !sent[3] {
		t.Fatalf("start ids = %v, want 2 and 3", sent)
	}
	for i, ch := range []chan error{first, second} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("waiter %d returned %v after the result ack", i+1, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("waiter %d did not resume after the result ack", i+1)
		}
	}
}

// TestAuditWaitWakesOnHardPause checks that a hard pause wakes a waiting start
// immediately with the outage error instead of letting it sit out the full
// backpressure timeout.
func TestAuditWaitWakesOnHardPause(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)
	pendingResultFor(gate, auditKindCommand, 1)

	begun := make(chan error, 1)
	go func() { begun <- gate.startCommand(context.Background(), 2, "echo blocked") }()
	waitParked(t, 1)

	gate.hardPause(auditKindCommand, 1)
	select {
	case err := <-begun:
		if !errors.Is(err, errAuditUnavailable) {
			t.Fatalf("start error = %v, want errAuditUnavailable after the hard pause", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("start wait did not wake on the hard pause")
	}
}

// TestAuditWaitWakesOnAbortResult checks that ending the in-flight result's
// context wakes a waiting start right away with the outage error.
func TestAuditWaitWakesOnAbortResult(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)
	ctx, cancel := context.WithCancel(context.Background())

	resultDone := make(chan bool, 1)
	go func() { resultDone <- gate.result(ctx, 1, 0) }()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("result frame was never sent")
	}

	begun := make(chan error, 1)
	go func() { begun <- gate.startCommand(context.Background(), 2, "echo next") }()
	waitParked(t, 1)

	cancel()
	select {
	case err := <-begun:
		if !errors.Is(err, errAuditUnavailable) {
			t.Fatalf("start error = %v, want errAuditUnavailable after the result wait ended", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("start wait did not wake when the result wait ended")
	}
	if ok := <-resultDone; ok {
		t.Fatal("result reported success after its context ended")
	}
}

// TestAuditWaitWakesOnStartAbort checks the soft-pause wake path: an aborted
// start pauses the gate, and a start waiting on a pending result must report
// the outage instead of waiting out the backpressure timeout.
func TestAuditWaitWakesOnStartAbort(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)
	pendingResultFor(gate, auditKindCommand, 1)

	// A start that is actually in flight when it is aborted: abort only pauses
	// when the start was still pending.
	gate.mu.Lock()
	if _, err := gate.admitLocked(ackKey{auditKindCommand, 99}); err != nil {
		gate.mu.Unlock()
		t.Fatalf("admitLocked: %v", err)
	}
	gate.mu.Unlock()

	begun := make(chan error, 1)
	go func() { begun <- gate.startCommand(context.Background(), 2, "echo blocked") }()
	waitParked(t, 1)

	if !gate.abort(auditKindCommand, 99) {
		t.Fatal("abort of a pending start did not pause the gate")
	}
	select {
	case err := <-begun:
		if !errors.Is(err, errAuditUnavailable) {
			t.Fatalf("start error = %v, want errAuditUnavailable after the start abort", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("start wait did not wake on the start abort")
	}
}

// TestAuditAbortAfterAckDoesNotPause covers the ack/timeout tie: when the ack
// is processed first (removing the pending start and clearing the soft pause)
// and the select then takes the timeout branch, abort must not re-pause the
// gate with no pending start left to clear it.
func TestAuditAbortAfterAckDoesNotPause(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	pauses := 0
	gate.onPause = func(string) { pauses++ }

	gate.mu.Lock()
	if _, err := gate.admitLocked(ackKey{auditKindCommand, 5}); err != nil {
		gate.mu.Unlock()
		t.Fatalf("admitLocked: %v", err)
	}
	gate.mu.Unlock()
	gate.Ack(5, "start")

	if aborted := gate.abort(auditKindCommand, 5); aborted {
		t.Fatal("abort reported a pause after the start was acknowledged")
	}
	gate.mu.Lock()
	paused := gate.paused
	gate.mu.Unlock()
	if paused {
		t.Fatal("abort after ack soft-paused the gate with no pending start left to clear it")
	}
	if pauses != 0 {
		t.Fatalf("abort after ack notified a pause %d time(s)", pauses)
	}
	if _, err := gate.admitStart(context.Background(), ackKey{auditKindCommand, 6}); err != nil {
		t.Fatalf("gate unusable after the ack/abort race: %v", err)
	}
}

// TestAuditWaitTimeoutsLeaveNoGoroutines checks that the watcher goroutine and
// timer of a waited-out start are cleaned up: 100 consecutive timeouts must not
// leave any goroutine inside the gate wait. The count is stack-scoped, not the
// global goroutine count, so unrelated test goroutines cannot mask a leak.
func TestAuditWaitTimeoutsLeaveNoGoroutines(t *testing.T) {
	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, 5*time.Millisecond)
	pendingResultFor(gate, auditKindCommand, 1)

	deadline := time.Now().Add(time.Second)
	for gateWaitGoroutines() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := gateWaitGoroutines(); got != 0 {
		t.Fatalf("%d goroutines were already inside the gate wait before the loop", got)
	}

	for i := 0; i < 100; i++ {
		err := gate.startCommand(context.Background(), uint64(i+2), "echo blocked")
		if !errors.Is(err, errAuditBackpressure) {
			t.Fatalf("iteration %d error = %v, want errAuditBackpressure", i, err)
		}
	}
	// Every timeout's watcher must leave the wait; a watcher that outlives its
	// timer keeps the count above zero here.
	deadline = time.Now().Add(2 * time.Second)
	for gateWaitGoroutines() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := gateWaitGoroutines(); got != 0 {
		t.Fatalf("%d goroutines still inside the gate wait after 100 timeouts", got)
	}
}

// TestAuditWaitWakesOnCmdError pins the relay cmd-error path: an admitted start
// receives the error and hard-pauses the gate, which must wake a start waiting
// on the previous result instead of leaving it to its own timeout.
func TestAuditWaitWakesOnCmdError(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)

	// One admitted start waiting for its own ack.
	admittedDone := make(chan error, 1)
	go func() { admittedDone <- gate.startCommand(context.Background(), 2, "echo admitted") }()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) != 1 {
		t.Fatal("admitted start frame was not sent")
	}

	// A second start parked behind the previous result.
	pendingResultFor(gate, auditKindCommand, 1)
	waiterDone := make(chan error, 1)
	go func() { waiterDone <- gate.startCommand(context.Background(), 3, "echo waiting") }()
	waitParked(t, 1)

	// The relay reports a cmd-error to the admitted start.
	select {
	case conn.auditSeen <- "audit-unavailable":
	default:
	}

	select {
	case err := <-waiterDone:
		if !errors.Is(err, errAuditUnavailable) {
			t.Fatalf("waiting start error = %v, want errAuditUnavailable after the cmd-error", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("waiting start did not wake on the cmd-error")
	}
	select {
	case err := <-admittedDone:
		if !errors.Is(err, errAuditUnavailable) {
			t.Fatalf("admitted start error = %v, want errAuditUnavailable after the cmd-error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("admitted start did not return on the cmd-error")
	}
	// The waiter must never have sent a start frame.
	frames := fc.snapshot()
	if len(frames) != 1 {
		t.Fatalf("frames = %d, want only the admitted start", len(frames))
	}
	if id := decodeAudit(t, frames[0]).ID; id != 2 {
		t.Fatalf("frame id = %d, want 2", id)
	}
}

// TestAuditWaitEarlyExitLeavesNoGoroutines covers the ack-success path: the wait
// ends because the result was acknowledged, and its watcher goroutine must exit
// right away through the interrupted channel instead of living until the audit
// timeout. The check counts goroutines by stack scope, not the global count, so
// unrelated goroutines entering or leaving around it cannot mask a leak.
func TestAuditWaitEarlyExitLeavesNoGoroutines(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)
	pendingResultFor(gate, auditKindCommand, 1)

	deadline := time.Now().Add(time.Second)
	for gateWaitGoroutines() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := gateWaitGoroutines(); got != 0 {
		t.Fatalf("%d goroutines were already inside the gate wait before the test", got)
	}

	begun := make(chan error, 1)
	go func() { begun <- gate.startCommand(context.Background(), 2, "echo next") }()
	waitParked(t, 1)
	// A parked start means its waiter goroutine plus the watcher it started.
	if got := gateWaitGoroutines(); got != 2 {
		t.Fatalf("gate wait goroutines = %d while parked, want 2", got)
	}

	gate.ack(context.Background(), auditKindCommand, 1, "result")
	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("start frame was not sent after the result ack")
	}
	gate.Ack(2, "start")
	select {
	case err := <-begun:
		if err != nil {
			t.Fatalf("start reported %v after its ack", err)
		}
	case <-time.After(time.Second):
		t.Fatal("start did not return after its ack")
	}

	// Both the waiter goroutine and its watcher must leave the wait; without
	// closing the interrupted channel the watcher would sit until the 30s
	// timeout. The scoped count ignores unrelated test goroutines.
	deadline = time.Now().Add(2 * time.Second)
	for gateWaitGoroutines() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := gateWaitGoroutines(); got != 0 {
		t.Fatalf("%d goroutines still inside the gate wait after it ended", got)
	}
}

func TestAuditFileAckIsNotReleasedByCommandAck(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)

	finished := make(chan bool, 1)
	go func() {
		finished <- gate.FinishFile(context.Background(), 1, "push", "/srv/x", 3, "", "", "completed", "")
	}()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("file result frame was never sent")
	}
	// A command ack with the same numeric id must not release the file wait.
	gate.Ack(1, "result")
	select {
	case ok := <-finished:
		t.Fatalf("command ack released a file result wait: %v", ok)
	case <-time.After(30 * time.Millisecond):
	}
	gate.ack(context.Background(), auditKindFile, 1, "result")
	if ok := <-finished; !ok {
		t.Fatal("file result was not acknowledged by its own ack")
	}
}

// TestAuditResultReturnsPromptlyWhenSessionEnds checks that a result wait
// gives up as soon as the session context ends instead of sitting out the
// full ack timeout, so Serve can finish.
func TestAuditResultReturnsPromptlyWhenSessionEnds(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 30*time.Second)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan bool, 1)
	go func() { done <- gate.result(ctx, 3, 0) }()

	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("result frame was not sent")
	}
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("result reported success without an ack")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("result waited for the ack timeout after the session context ended")
	}
}

// TestAuditGateLimitsOpenFileTransfers pins the per-session cap that stops one
// approved operator from exhausting audit bookkeeping and host file
// descriptors.
func TestAuditGateLimitsOpenFileTransfers(t *testing.T) {
	old := MaxOpenFileTransfers
	MaxOpenFileTransfers = 2
	t.Cleanup(func() { MaxOpenFileTransfers = old })

	conn, _ := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	if !gate.acquireTransferSlot() || !gate.acquireTransferSlot() {
		t.Fatal("slots under the limit were refused")
	}
	if gate.acquireTransferSlot() {
		t.Fatal("a slot above the limit was granted")
	}
	if got := gate.openTransfers.Load(); got != 2 {
		t.Fatalf("open transfers = %d, want 2 after the refused attempt", got)
	}
	gate.releaseTransferSlot()
	if !gate.acquireTransferSlot() {
		t.Fatal("released slot was not reusable")
	}
}

// beginFileWithAck starts an audited transfer and acknowledges its start so
// the test can drive the gate without a live relay.
func beginFileWithAck(t *testing.T, gate *auditGate, fc *fakeFC, path string) uint64 {
	t.Helper()
	type result struct {
		id  uint64
		err error
	}
	// Take the frame baseline before the goroutine starts: nothing else writes
	// to fc, so the count is stable, while a baseline sampled after the launch
	// can already include the start frame the goroutine just wrote and then
	// wait forever for one more.
	before := len(fc.snapshot())
	done := make(chan result, 1)
	go func() {
		id, err := gate.BeginFile(context.Background(), "push", path)
		done <- result{id, err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for len(fc.snapshot()) == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) == before {
		select {
		case res := <-done:
			t.Fatalf("BeginFile returned %v without sending a start frame", res.err)
		default:
			t.Fatal("file start frame was not sent")
		}
	}
	start := decodeAudit(t, frames[len(frames)-1])
	gate.ack(context.Background(), auditKindFile, start.ID, "start")
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("BeginFile: %v", res.err)
		}
		return res.id
	case <-time.After(time.Second):
		t.Fatal("BeginFile did not return after the ack")
		return 0
	}
}

// waitFileResult polls the fake relay until a result frame with the given id
// shows up, returning it decoded.
func waitFileResult(t *testing.T, fc *fakeFC, id uint64) auditFrame {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, f := range fc.snapshot() {
			a := decodeAudit(t, f)
			if a.Phase == "result" && a.ID == id {
				return a
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no result frame for id %d", id)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestInterruptedTransfersReleaseOpenSlots covers dropped transfers: each one
// releases its per-session slot, so repeated disconnects do not permanently
// exhaust the open-transfer limit.
func TestInterruptedTransfersReleaseOpenSlots(t *testing.T) {
	old := MaxOpenFileTransfers
	MaxOpenFileTransfers = 2
	t.Cleanup(func() { MaxOpenFileTransfers = old })

	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)

	for i := 0; i < 2; i++ {
		id := beginFileWithAck(t, gate, fc, fmt.Sprintf("/srv/drop-%d.bin", i))
		tr := newFileTransfer(context.Background(), gate, "push", true, "/srv/remote", "/srv/local", id, nil, nil)
		tr.TransferError(errors.New("connection dropped"))
		// The session is alive here, so Close reports the transfer as unknown and
		// waits for that record's ack; ack it as the relay would.
		closed := make(chan error, 1)
		go func() { closed <- tr.Close() }()
		waitFileResult(t, fc, id)
		gate.ack(context.Background(), auditKindFile, id, "result")
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("Close interrupted transfer: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Close did not return after the unknown result ack")
		}
	}
	if got := gate.openTransfers.Load(); got != 0 {
		t.Fatalf("open transfers = %d, want 0 after two dropped transfers", got)
	}
	// A new transfer must fit again; with the leak it would exceed the limit.
	_ = beginFileWithAck(t, gate, fc, "/srv/next.bin")
}

// TestAuditCommandTextTruncatesOverLongCommand covers P2-1: an over-long
// command is recorded with a truncated text but the full SHA-256, and the
// encoded start frame stays inside the control-frame limit so it can never
// tear the session down.
func TestAuditCommandTextTruncatesOverLongCommand(t *testing.T) {
	// A command bigger than a control frame: the agent refuses commands over
	// MaxCommandBytes, but a non-agent client could still send one, and the
	// audit text must be cut while the hash covers the whole command.
	command := strings.Repeat("a", proto.MaxControlFrame+1024)
	text, sum := auditCommandText(command)
	if len(text) > maxAuditCommandText+len(truncatedCommandMarker) {
		t.Fatalf("truncated text = %d bytes, want <= %d", len(text), maxAuditCommandText)
	}
	if !strings.Contains(text, "已截断") {
		t.Fatalf("truncated text does not name the cut: %q…", text[:min(64, len(text))])
	}
	wantSum := sha256.Sum256([]byte(command))
	if sum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("text_sha256 = %q, want the full-command hash", sum)
	}
	if !utf8.ValidString(text) {
		t.Fatal("truncated text split a UTF-8 rune")
	}
}

// TestAuditCommandTextKeepsShortCommand pins the common path: a command whose
// JSON encoding fits the frame budget is recorded verbatim.
func TestAuditCommandTextKeepsShortCommand(t *testing.T) {
	command := "echo hello\nprintf '%s'\n"
	text, sum := auditCommandText(command)
	if text != command {
		t.Fatalf("short command text = %q, want verbatim", text)
	}
	wantSum := sha256.Sum256([]byte(command))
	if sum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("text_sha256 = %q, want the command hash", sum)
	}
}

// TestAuditCommandTextCapsEscapedCommand pins the other shape a frame can
// outgrow: a short-looking command full of characters JSON escapes twice its
// text length. The recorded text is cut even though len(command) is small.
func TestAuditCommandTextCapsEscapedCommand(t *testing.T) {
	// Each `"` becomes `\"`; 40 KiB of quotes encodes to ~80 KiB.
	command := strings.Repeat(`"`, 40<<10)
	text, sum := auditCommandText(command)
	encoded := encodedJSONLen(text)
	if encoded+len(text)+512 > proto.MaxControlFrame {
		t.Fatalf("recorded text still encodes to %d escaped bytes", encoded)
	}
	if len(text) >= len(command) {
		t.Fatalf("escaped command was not truncated: %d >= %d", len(text), len(command))
	}
	wantSum := sha256.Sum256([]byte(command))
	if sum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("text_sha256 = %q, want the full-command hash", sum)
	}
}

// TestFinishFileReleasesSlotAfterResultRegistered covers the relay's 64-pending
// cap versus the host's 64-admission bound: the host must register the pending
// result before releasing the transfer slot, so a new start admitted by the
// freed slot waits for the result ack instead of sending its start frame
// ahead of the previous result (which the relay would refuse as too many
// pending records and hard-pause the session).
func TestFinishFileReleasesSlotAfterResultRegistered(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, time.Second)
	oldMax := MaxOpenFileTransfers
	MaxOpenFileTransfers = 1
	t.Cleanup(func() { MaxOpenFileTransfers = oldMax })

	ctx := context.Background()
	type beginOutcome struct {
		id  uint64
		err error
	}
	begun := make(chan beginOutcome, 1)
	go func() {
		id, err := gate.BeginFile(ctx, "push", "/tmp/a")
		begun <- beginOutcome{id, err}
	}()
	deadline := time.Now().Add(time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("file start frame was never sent")
	}
	started := decodeAudit(t, fc.snapshot()[0])
	gate.ack(context.Background(), auditKindFile, started.ID, "start")
	out := <-begun
	if out.err != nil {
		t.Fatalf("BeginFile: %v", out.err)
	}

	// Hold the gate lock while FinishFile starts. With the result registered
	// before the slot is released, FinishFile blocks on the lock with the slot
	// still held. The old order released the slot first, so the slot was free
	// while the pending result did not exist yet and a second BeginFile could
	// pass admission.
	gate.mu.Lock()
	finished := make(chan bool, 1)
	go func() {
		finished <- gate.FinishFile(ctx, out.id, "push", "/tmp/a", 0, "", "", "completed", "")
	}()
	time.Sleep(100 * time.Millisecond)
	if gate.acquireTransferSlot() {
		gate.releaseTransferSlot()
		gate.mu.Unlock()
		t.Fatal("transfer slot was released before the pending result was registered")
	}
	gate.mu.Unlock()

	deadline = time.Now().Add(time.Second)
	for len(fc.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	gate.ack(context.Background(), auditKindFile, out.id, "result")
	select {
	case ok := <-finished:
		if !ok {
			t.Fatal("FinishFile did not report success after its result ack")
		}
	case <-time.After(time.Second):
		t.Fatal("FinishFile did not return after its result ack")
	}
	if !gate.acquireTransferSlot() {
		t.Fatal("transfer slot was not released after FinishFile")
	}
	gate.releaseTransferSlot()
}

// beginFileCmdAcked starts one destructive FileCmd and acks its start record,
// returning the audit id once BeginFileCmd admits it.
func beginFileCmdAcked(t *testing.T, gate *auditGate, fc *fakeFC, op, path string) uint64 {
	t.Helper()
	type res struct {
		id  uint64
		err error
	}
	// Sample the frame baseline before the goroutine starts: sampling after
	// the launch can already include the start frame it just wrote, and the
	// wait below would then be for one more frame that never comes (same
	// reason beginFileWithAck samples first).
	before := len(fc.snapshot())
	done := make(chan res, 1)
	go func() {
		id, err := gate.BeginFileCmd(context.Background(), op, path, "")
		done <- res{id: id, err: err}
	}()
	// The deadline is generous on purpose: CI runners share the box with the
	// other package suites under -race, and a scheduling stall must not be
	// reported as a missing start frame.
	deadline := time.Now().Add(10 * time.Second)
	for len(fc.snapshot()) <= before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) <= before {
		select {
		case r := <-done:
			t.Fatalf("BeginFileCmd sent no start frame (it returned %v)", r.err)
		default:
			t.Fatalf("BeginFileCmd sent no start frame")
		}
	}
	start := decodeAudit(t, frames[len(frames)-1])
	gate.ack(context.Background(), auditKindFile, start.ID, "start")
	select {
	case r := <-done:
		if r.err != nil || r.id == 0 {
			t.Fatalf("BeginFileCmd = %d, %v", r.id, r.err)
		}
		return r.id
	case <-time.After(2 * time.Second):
		t.Fatalf("BeginFileCmd did not return after its ack")
		return 0
	}
}

// TestFileCmdSharesOpenTransferBudget pins the host-side admission for
// destructive FileCmd requests: BeginFile (content moves) and BeginFileCmd
// (remove/rename/…) share one open-handle budget, matching the relay's
// per-session pending cap for kind=file. Without a slot for FileCmd, 64 open
// transfers plus one FileCmd is refused by the relay, and that refusal used to
// hard-pause the whole session so every later exec/push/pull failed.
func TestFileCmdSharesOpenTransferBudget(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 2*time.Second)
	defer func(prev int64) { MaxOpenFileTransfers = prev }(MaxOpenFileTransfers)
	MaxOpenFileTransfers = 2

	idA := beginFileCmdAcked(t, gate, fc, "remove", "/srv/a")
	beginFileCmdAcked(t, gate, fc, "remove", "/srv/b")

	before := len(fc.snapshot())
	if _, err := gate.BeginFileCmd(context.Background(), "remove", "/srv/c", ""); !errors.Is(err, errTooManyTransfers) {
		t.Fatalf("third FileCmd = %v, want the host's own %v refusal", err, errTooManyTransfers)
	}
	if after := len(fc.snapshot()); after != before {
		t.Fatalf("over-budget FileCmd sent %d extra frames, want 0 (the relay must not be asked)", after-before)
	}

	// A content transfer shares the same budget: with two FileCmd handles open,
	// BeginFile is refused too.
	if _, err := gate.BeginFile(context.Background(), "push", "/srv/x"); !errors.Is(err, errTooManyTransfers) {
		t.Fatalf("BeginFile over the shared budget = %v, want errTooManyTransfers", err)
	}

	// Finishing a FileCmd releases its slot again: the next start is sent and
	// admitted after its ack.
	finishFileCmdAcked(t, gate, fc, idA, "remove", "/srv/a")
	beginFileCmdAcked(t, gate, fc, "remove", "/srv/d")
}

// finishFileCmdAcked finishes one FileCmd and acks the result record.
func finishFileCmdAcked(t *testing.T, gate *auditGate, fc *fakeFC, id uint64, op, path string) {
	t.Helper()
	// Sample the frame baseline before the goroutine starts: sampling after
	// the launch can already include the result frame it just wrote, and the
	// wait below would then be for one more frame that never comes (same
	// reason beginFileCmdAcked samples first).
	before := len(fc.snapshot())
	done := make(chan bool, 1)
	go func() {
		done <- gate.FinishFileCmd(context.Background(), id, op, path, "", "completed", "")
	}()
	// The deadline is generous on purpose: CI runners share the box with the
	// other package suites under -race, and a scheduling stall must not be
	// reported as a missing result frame.
	deadline := time.Now().Add(10 * time.Second)
	for len(fc.snapshot()) <= before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) <= before {
		select {
		case ok := <-done:
			t.Fatalf("FinishFileCmd sent no result frame (it returned %v)", ok)
		default:
			t.Fatalf("FinishFileCmd sent no result frame")
		}
	}
	gate.ack(context.Background(), auditKindFile, id, "result")
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("FinishFileCmd reported failure after its ack")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FinishFileCmd did not return after its ack")
	}
}

// TestFinishFileCmdAckedSamplesBeforeLaunch pins the baseline ordering that
// keeps finishFileCmdAcked race-free: FinishFileCmd writes exactly one frame,
// so a baseline sampled after the launch can already count that frame and
// leave the helper waiting for a second frame that never comes — the schedule
// behind the budget-sized "FinishFileCmd sent no result frame" CI flakes.
// The armed write barrier turns the helper's baseline sample into a
// write-then-count point, so the polluted schedule is produced by events, not
// by a sleep racing the scheduler.
func TestFinishFileCmdAckedSamplesBeforeLaunch(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 10*time.Second)

	id := beginFileCmdAcked(t, gate, fc, "remove", "/srv/a")

	// The barrier is consumed by the helper's next snapshot from this
	// goroutine, its baseline sample. Bug shape (sampling after the launch):
	// the launched FinishFileCmd lands its frame into the window, the append
	// closes landed, the sample releases on that event and counts it - red
	// after the helper's own 10s budget, not after any clock wait here.
	// Fixed shape (order under test): no writer exists at the sample, the
	// barrier releases on its fallback and the count is clean. The fallback
	// is the one residual wall-clock input; it only bounds the green side's
	// duration (green holds for any positive value) and a false red is
	// structurally impossible, because the correct order cannot count a
	// frame that does not exist before the sample. Missed red would need
	// the launched goroutine to reach WriteFrame only after the whole
	// fallback window - then the pin passes while the bug stays, a silent
	// missed pin, never a flake in the failing direction.
	fc.armSnapshotGate(time.Second)
	t.Cleanup(func() {
		fc.mu.Lock()
		unconsumed := fc.gate != nil && !fc.gate.consumed
		fc.mu.Unlock()
		if unconsumed {
			t.Error("the snapshot barrier stayed armed: the helper never sampled from this goroutine, so this pin is inert")
		}
	})
	finishFileCmdAcked(t, gate, fc, id, "remove", "/srv/a")

	if got := len(fc.snapshot()); got != 2 {
		t.Fatalf("frame count = %d, want the start and result records", got)
	}
}

// TestStartRefusalDoesNotPauseSession pins the relay's per-session pending-cap
// refusal: when the relay refuses one start record because the session already
// has too many pending records, that is a refusal of this operation, not an
// audit outage. The waiting start fails with errAuditRefused, the gate stays
// unpaused, and the next start is admitted normally.
func TestStartRefusalDoesNotPauseSession(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 10*time.Second)

	res := make(chan error, 1)
	go func() {
		_, err := gate.BeginFileCmd(context.Background(), "remove", "/srv/one-too-many", "")
		res <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) == 0 {
		t.Fatal("BeginFileCmd sent no start frame")
	}
	start := decodeAudit(t, frames[0])
	conn.noteStartRefusal(auditKindFile, start.ID)
	select {
	case err := <-res:
		if !errors.Is(err, errAuditRefused) {
			t.Fatalf("refused begin error = %v, want errAuditRefused", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("begin did not return after the start refusal")
	}
	if gate.paused || gate.hardPaused {
		t.Fatal("a per-session pending-cap refusal paused the session")
	}
	if conn.AuditFailed() {
		t.Fatal("a per-session pending-cap refusal marked the audit channel as failed")
	}

	// The next start still goes through and is admitted after its ack.
	id := beginFileCmdAcked(t, gate, fc, "remove", "/srv/next")
	if id == 0 {
		t.Fatal("next start after a refusal was not admitted")
	}
}

// TestResultRefusalSettlesWithoutPause pins the teardown-window case: the
// relay refused a result by name because the record's start is no longer
// pending (its close sweep already settled the record as unknown). That
// refusal ends this result's wait without marking the channel failed or
// hard-pausing the session: a host that is already finishing up must not show
// an audit-outage pause it never needed.
func TestResultRefusalSettlesWithoutPause(t *testing.T) {
	conn, fc := newAuditTestConn()
	gate := newAuditGate(conn, 10*time.Second)

	done := make(chan bool, 1)
	go func() { done <- gate.result(context.Background(), 7, 0) }()
	deadline := time.Now().Add(10 * time.Second)
	for len(fc.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(fc.snapshot()) == 0 {
		t.Fatal("result frame was never sent")
	}
	conn.noteResultRefusal(auditKindCommand, 7)
	select {
	case ok := <-done:
		if ok {
			t.Fatal("refused result reported success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("result wait did not end after the result refusal")
	}
	if gate.paused || gate.hardPaused {
		t.Fatal("a per-record result refusal paused the session")
	}
	if conn.AuditFailed() {
		t.Fatal("a per-record result refusal marked the audit channel failed")
	}
	gate.mu.Lock()
	pending := len(gate.pendingResults)
	gate.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending results after the refusal = %d, want 0", pending)
	}
	// The session stays usable: the next start is admitted after its ack.
	id := beginFileCmdAcked(t, gate, fc, "remove", "/srv/next")
	if id == 0 {
		t.Fatal("next start after a result refusal was not admitted")
	}
}

// TestOversizedAuditFrameFailsOperationOnly covers the fallback for a frame
// Dispatch refuses before sending (the file payloads are truncated to fit, so
// this is defense in depth): because the frame never reaches the relay no ack
// can clear a pause, so the refusal must fail only that operation.
func TestOversizedAuditFrameFailsOperationOnly(t *testing.T) {
	conn, _ := newScriptedServeConn(t)
	gate := newAuditGate(conn, 2*time.Second)

	huge, _ := json.Marshal(auditFrame{
		Kind:  auditKindFile,
		Phase: "start",
		ID:    1,
		Dir:   "pull",
		Path:  strings.Repeat("x", proto.MaxControlFrame),
	})
	if err := gate.beginKind(context.Background(), auditKindFile, 1, huge); !errors.Is(err, errAuditRecordTooLarge) {
		t.Fatalf("oversized begin error = %v, want %v", err, errAuditRecordTooLarge)
	}
	if gate.paused || gate.hardPaused {
		t.Fatal("an oversized frame the relay never saw paused the session")
	}
	gate.mu.Lock()
	_, pending := gate.pendingStarts[ackKey{kind: auditKindFile, id: 1}]
	gate.mu.Unlock()
	if pending {
		t.Fatal("refused start stayed registered in the gate")
	}

	// The next start still goes through.
	small, _ := json.Marshal(auditFrame{Kind: auditKindFile, Phase: "start", ID: 2, Dir: "pull", Path: "/srv/ok"})
	res := make(chan error, 1)
	go func() { res <- gate.beginKind(context.Background(), auditKindFile, 2, small) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gate.ack(context.Background(), auditKindFile, 2, "start")
		select {
		case err := <-res:
			if err != nil {
				t.Fatalf("begin after the refusal = %v, want success", err)
			}
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("begin after the oversized refusal never returned")
}

// beginOnePath starts one audited FileCmd and waits until its start frame is
// on the wire, returning the audit id from that frame. The settle sleep lets
// this begin park in the gate's select before the next begin starts, which
// fixes the order the waiters queue up in — the refusal signal is handed to the
// first parked waiter, so a decoy begun first is the one that eats it.
func beginOnePath(t *testing.T, gate *auditGate, fc *fakeFC, done chan beginOutcome, path string) uint64 {
	t.Helper()
	// Baseline before the launch: sampling after it can already include the
	// frame the goroutine just wrote, and then the wait is for one more frame
	// that never comes (same reason beginFileWithAck samples first).
	before := len(fc.snapshot())
	p := path
	go func() {
		_, err := gate.BeginFileCmd(context.Background(), "remove", p, "")
		done <- beginOutcome{path: p, err: err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for len(fc.snapshot()) <= before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	frames := fc.snapshot()
	if len(frames) <= before {
		t.Fatalf("BeginFileCmd for %s sent no start frame", path)
	}
	start := decodeAudit(t, frames[len(frames)-1])
	if start.Path != path {
		t.Fatalf("last start frame path = %q, want %q", start.Path, path)
	}
	time.Sleep(30 * time.Millisecond)
	return start.ID
}

type beginOutcome struct {
	path string
	err  error
}

// TestConcurrentStartRefusalsWakeEveryWaiter pins the wake-up path when
// refusals land while several begins are parked. The gate signals refusals on
// one shared token and then looks up only its own (kind, id): a token taken by
// a waiter whose start was not refused is neither re-armed nor re-checked, so
// the refused begin sits out AuditTimeout, aborts and soft-pauses the whole
// session — the behaviour the per-(kind,id) routing was added to avoid. The
// decoy parks first, so the first refusal is consumed by the wrong waiter; the
// second refusal then wakes a waiter that is not its owner either.
func TestConcurrentStartRefusalsWakeEveryWaiter(t *testing.T) {
	for round := 0; round < 6; round++ {
		t.Run(fmt.Sprintf("round%d", round), func(t *testing.T) {
			conn, fc := newAuditTestConn()
			const ackTimeout = 5 * time.Second
			gate := newAuditGate(conn, ackTimeout)
			done := make(chan beginOutcome, 3)

			decoy := beginOnePath(t, gate, fc, done, "/srv/decoy")
			first := beginOnePath(t, gate, fc, done, "/srv/refused-1")
			second := beginOnePath(t, gate, fc, done, "/srv/refused-2")

			started := time.Now()
			conn.noteStartRefusal(auditKindFile, first)
			conn.noteStartRefusal(auditKindFile, second)

			for seen := 0; seen < 2; seen++ {
				select {
				case r := <-done:
					if !errors.Is(r.err, errAuditRefused) {
						t.Fatalf("refused begin %s: error = %v, want errAuditRefused", r.path, r.err)
					}
					if elapsed := time.Since(started); elapsed > ackTimeout {
						t.Fatalf("refused begin %s returned only after %v, i.e. on the ack timeout", r.path, elapsed)
					}
				case <-time.After(3 * ackTimeout):
					t.Fatalf("only %d of the two refused begins returned", seen)
				}
			}
			gate.ack(context.Background(), auditKindFile, decoy, "start")
			select {
			case r := <-done:
				if r.err != nil {
					t.Fatalf("decoy begin error = %v, want nil", r.err)
				}
			case <-time.After(3 * ackTimeout):
				t.Fatal("decoy begin did not return after its ack")
			}
			gate.mu.Lock()
			paused := gate.paused || gate.hardPaused
			gate.mu.Unlock()
			if paused {
				t.Fatal("per-session pending-cap refusals paused the session")
			}
			conn.refusedMu.Lock()
			leftover := len(conn.refusedStarts)
			conn.refusedMu.Unlock()
			if leftover != 0 {
				t.Fatalf("%d refusals left unconsumed in the gate", leftover)
			}
		})
	}
}

// TestStartRefusalWakesOwnerAmongOtherWaiters is the reviewer's probe: three
// begins wait, only the last one is refused, and the two unrelated waiters are
// parked first. The shared token goes to a waiter that does not own the
// refusal, and nothing re-checks the pending refusals afterwards, so the
// refused begin never wakes.
func TestStartRefusalWakesOwnerAmongOtherWaiters(t *testing.T) {
	for round := 0; round < 6; round++ {
		t.Run(fmt.Sprintf("round%d", round), func(t *testing.T) {
			conn, fc := newAuditTestConn()
			const ackTimeout = 5 * time.Second
			gate := newAuditGate(conn, ackTimeout)
			done := make(chan beginOutcome, 3)

			firstDecoy := beginOnePath(t, gate, fc, done, "/srv/decoy-1")
			secondDecoy := beginOnePath(t, gate, fc, done, "/srv/decoy-2")
			refused := beginOnePath(t, gate, fc, done, "/srv/refused")

			started := time.Now()
			conn.noteStartRefusal(auditKindFile, refused)

			select {
			case r := <-done:
				if r.path != "/srv/refused" {
					t.Fatalf("unexpected begin %s returned before the refused one was acked", r.path)
				}
				if !errors.Is(r.err, errAuditRefused) {
					t.Fatalf("refused begin error = %v, want errAuditRefused", r.err)
				}
				if elapsed := time.Since(started); elapsed > ackTimeout {
					t.Fatalf("refused begin returned only after %v, i.e. on the ack timeout, not on its refusal", elapsed)
				}
			case <-time.After(3 * ackTimeout):
				t.Fatal("the refused begin timed out instead of waking on its refusal")
			}
			gate.ack(context.Background(), auditKindFile, firstDecoy, "start")
			gate.ack(context.Background(), auditKindFile, secondDecoy, "start")
			for i := 0; i < 2; i++ {
				select {
				case r := <-done:
					if r.err != nil {
						t.Fatalf("decoy begin %s error = %v, want nil", r.path, r.err)
					}
				case <-time.After(3 * ackTimeout):
					t.Fatalf("only %d of the two acked decoys returned", i)
				}
			}
			gate.mu.Lock()
			paused := gate.paused || gate.hardPaused
			gate.mu.Unlock()
			if paused {
				t.Fatal("a routed refusal paused the session")
			}
		})
	}
}
