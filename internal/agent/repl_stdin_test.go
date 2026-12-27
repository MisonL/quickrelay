package agent

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestStdinReaderStopsAfterStopReading pins that the REPL's stdin goroutine
// gives up instead of parking forever on a line nobody reads any more. Run
// stops the reader when it returns; a script with more lines than Run ever
// consumes must then let the scan goroutine finish. Before the fix the send to
// the buffered line channel blocked the goroutine for the life of the process.
func TestStdinReaderStopsAfterStopReading(t *testing.T) {
	// A piped script: quit arrives first, the rest is never read.
	r := newStdinReader(strings.NewReader("quit\n" + strings.Repeat("exec echo tail\n", 8)))
	r.stopReading()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stdin scan goroutine kept running after stopReading")
	}
}

// blockedReader yields its buffered text and then parks in Read, the way a
// terminal does while the REPL is idle.
type blockedReader struct {
	buf     *strings.Reader
	release chan struct{}
}

func (b *blockedReader) Read(p []byte) (int, error) {
	if n, err := b.buf.Read(p); n > 0 || err != io.EOF {
		return n, err
	}
	<-b.release
	return 0, io.EOF
}

// TestStdinReaderStopsWithPendingRead pins the bounded case: the scan goroutine
// is parked in Read, and once the reader yields (the caller closes the input,
// which only the owner of the reader may do) the goroutine must finish rather
// than hand a line over to a REPL that has already returned.
func TestStdinReaderStopsWithPendingRead(t *testing.T) {
	in := &blockedReader{buf: strings.NewReader("exec echo one\n"), release: make(chan struct{})}
	r := newStdinReader(in)
	if line := <-r.lines; line != "exec echo one" {
		t.Fatalf("first line = %q, want the buffered command", line)
	}
	r.stopReading()
	close(in.release)
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("stdin scan goroutine kept running after the pending read returned")
	}
}

// readCountingStdin yields exactly one complete line and then blocks. Its first
// Read parks until the test closes release and then hands over that line; any
// later Read is counted and parks until the test closes park, so the reader
// never returns EOF on its own and never ends the input stream early. Two cases
// use it differently: TestStdinReaderDoesNotReadAgainAfterStop polls reads to
// find the parked first Read and asserts the scanner stops after stopReading,
// while TestRunGraceBranchPrefersTerminated releases the line only after
// synctest.Wait shows the REPL parked in the grace branch, and reads nothing
// further.
type readCountingStdin struct {
	first   string
	release chan struct{}
	park    chan struct{}
	reads   atomic.Int32
}

func (r *readCountingStdin) Read(p []byte) (int, error) {
	if r.reads.Add(1) == 1 {
		<-r.release
		return copy(p, r.first), nil
	}
	<-r.park
	return 0, io.EOF
}

// TestStdinReaderDoesNotReadAgainAfterStop pins the F3 fix: when the pending
// read returns a line after stopReading, the scanner hands that line over (the
// buffered channel takes it) and must then stop - not call Read again, because
// nothing would ever release that second read and the goroutine would linger
// for the life of the process.
func TestStdinReaderDoesNotReadAgainAfterStop(t *testing.T) {
	in := &readCountingStdin{first: "exec echo one\n", release: make(chan struct{}), park: make(chan struct{})}
	t.Cleanup(func() { close(in.park) })
	r := newStdinReader(in)
	// Wait until the scan goroutine is parked in its first Read.
	deadline := time.Now().Add(3 * time.Second)
	for in.reads.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if in.reads.Load() == 0 {
		t.Fatal("scan goroutine never started reading")
	}
	r.stopReading()
	close(in.release) // the pending read now returns a full line
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("scan goroutine did not finish; it started a second read (reads = %d)", in.reads.Load())
	}
	if got := in.reads.Load(); got != 1 {
		t.Fatalf("Read calls = %d, want 1: after stopReading the scanner must not start another read", got)
	}
}

// partialLineStdin is the reader for the partial-line case. Its first Read
// parks until released and then yields text without a newline, so the
// scanner still wants more data for that line; any later Read is counted and
// parks until the test ends.
type partialLineStdin struct {
	release chan struct{}
	park    chan struct{}
	reads   atomic.Int32
}

func (r *partialLineStdin) Read(p []byte) (int, error) {
	if r.reads.Add(1) == 1 {
		<-r.release
		return copy(p, []byte("exec echo partial")), nil
	}
	<-r.park
	return 0, io.EOF
}

// TestStdinReaderStopsAfterPartialLine pins the F3 follow-up: a pending read
// that returns a partial line (no newline) after stopReading must not make
// the scanner start another read. bufio.Scanner reads until it holds a full
// line, so a stop check in front of Scanner.Scan is not enough - it only runs
// between lines. Without the check in front of every read, the scanner parks
// in the next read and the goroutine lingers for the life of the process.
func TestStdinReaderStopsAfterPartialLine(t *testing.T) {
	in := &partialLineStdin{release: make(chan struct{}), park: make(chan struct{})}
	t.Cleanup(func() { close(in.park) })
	r := newStdinReader(in)
	// Wait until the scan goroutine is parked in its first Read.
	deadline := time.Now().Add(3 * time.Second)
	for in.reads.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if in.reads.Load() == 0 {
		t.Fatal("scan goroutine never started reading")
	}
	r.stopReading()
	close(in.release) // the pending read now returns a partial line
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("scan goroutine did not finish; it started a second read (reads = %d)", in.reads.Load())
	}
	if got := in.reads.Load(); got != 1 {
		t.Fatalf("Read calls = %d, want 1: after stopReading the scanner must not start another read", got)
	}
}

// TestUsedIDWindowIsBounded pins that the duplicate-request memory is capped:
// a session that sends many distinct ids keeps remembering only the most
// recent maxUsedRequestIDs of them, and the most recent retry is still
// refused.
func TestUsedIDWindowIsBounded(t *testing.T) {
	var w usedIDWindow
	const total = maxUsedRequestIDs*3 + 7
	for id := uint64(1); id <= total; id++ {
		if w.used(id) {
			t.Fatalf("id %d reported used before it was added", id)
		}
		w.add(id)
	}
	if got := len(w.ids); got != maxUsedRequestIDs {
		t.Fatalf("window holds %d ids, want the cap %d", got, maxUsedRequestIDs)
	}
	if w.used(1) {
		t.Fatal("the oldest id was still remembered after the window rolled over")
	}
	if !w.used(total) {
		t.Fatal("the newest id was not remembered")
	}
	if !w.used(total - maxUsedRequestIDs + 1) {
		t.Fatal("an id inside the window was dropped")
	}
}
