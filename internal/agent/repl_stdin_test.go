package agent

import (
	"io"
	"strings"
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
