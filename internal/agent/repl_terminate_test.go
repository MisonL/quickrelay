package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MisonL/quickrelay/internal/msg"
)

// TestRunGraceBranchPrefersTerminated pins the grace branch to ErrTerminated
// when a SIGTERM's bye echo also left an agent-quit SessionClosedError:
// termination outranks the session error, as the normal input branch and
// sessionEnd already do.
//
// The ordering is enforced with testing/synctest instead of wall-clock luck.
// The line can only reach stdin.lines after the test releases it, so when the
// first Wait finds the bubble blocked the select Run waits in is the outer one
// in the code as it stands. Closing s.ended makes the ended case its only
// ready one, and the second Wait holds the release until Run blocks again,
// which in the code as it stands is the grace branch's inner select. A
// goroutine parked in a sleep also counts as blocked, so the protocol is
// backed by a measurement rather than structure alone: the bubble's fake
// clock advances only while every goroutine is idle, and the test requires
// zero virtual time between the commit and the result - any advance means a
// wait or timer took part in the ordering, and the case goes red instead of
// grading through it silently. With no advance, the released line is the only
// thing the inner select can have answered, and the stdout record proves it
// was handled rather than answered around: exactly one newline-terminated
// record, decoded into response with unknown keys rejected, with no second value
// following it, and the fields compared one by one against the parse-error answer
// this line produces. A branch that returned early without touching handleLine,
// one that wrote a second line, one that appended a second JSON value to the
// same line, one that rewrote the parse-error text, and one that put a key
// outside the response struct on the wire all fail here, so the assertion pins
// content and not just the presence of a key. Deleting only the grace branch's
// terminated check therefore turns this red through takeSessionErr.
func TestRunGraceBranchPrefersTerminated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The shared counting reader fixture (also used by
		// TestStdinReaderDoesNotReadAgainAfterStop): the first Read parks
		// until released and then yields this one complete line, so the line
		// reaches stdin.lines exactly when the test says it may.
		in := &readCountingStdin{
			first:   probeLine + "\n",
			release: make(chan struct{}),
			park:    make(chan struct{}),
		}
		s := &Session{
			ended: make(chan struct{}),
		}
		// Closing the test-owned channels is idempotent and shared between
		// the scenario and the cleanup, so a failure part-way through still
		// lets the scan goroutine and Run wind down and exit: the cleanup
		// functions run inside the bubble, synctest.Test returns only after
		// every bubble goroutine has exited, and one that cannot exit shows
		// up as this test's deadlock failure instead of lingering until the
		// test process ends.
		closeEnded := sync.OnceFunc(func() { close(s.ended) })
		closeRelease := sync.OnceFunc(func() { close(in.release) })
		closePark := sync.OnceFunc(func() { close(in.park) })
		t.Cleanup(func() { closeEnded(); closeRelease(); closePark() })

		// The state a terminated session has after the relay echoes our bye:
		// terminated is set and an agent-quit error is recorded before ended
		// closes.
		s.terminated.Store(true)
		s.setSessionErr(&SessionClosedError{Reason: "agent-quit"})

		runErr := make(chan error, 1)
		var out bytes.Buffer
		go func() { runErr <- s.Run(in, &out) }()

		synctest.Wait()

		// Ordering discipline measured on the bubble's virtual clock: the
		// clock advances only while the whole bubble is idle, so any advance
		// between committing Run to the grace branch and the result means the
		// timer (or an injected wait) took part in the ordering.
		commit := time.Now()
		closeEnded()
		synctest.Wait()
		closeRelease()
		err := <-runErr
		if elapsed := time.Since(commit); elapsed != 0 {
			t.Fatalf("virtual clock advanced %v between committing Run to the grace branch and "+
				"the result; the bubble went idle, so a timer or an injected wait decided the "+
				"ordering instead of the released line", elapsed)
		}
		assertSingleParseErrorResponse(t, out.String())
		if errors.Is(err, ErrTerminated) {
			return
		}
		var closed *SessionClosedError
		if errors.As(err, &closed) {
			t.Fatalf("grace branch returned the session error (%v); it must prefer ErrTerminated "+
				"- terminated precedence is missing before takeSessionErr", err)
		}
		t.Fatalf("grace branch returned %v, want ErrTerminated", err)
	})
}

// probeLine is the queued input the case feeds the grace branch: not a command
// the REPL knows, so handling it must produce the parse-error response and
// nothing else.
const probeLine = "not-a-real-command"

// assertSingleParseErrorResponse pins the one stdout record the released line
// is allowed to leave behind: exactly one newline-terminated record, which
// decodes - rejecting any key the agent's response struct does not declare -
// into a response equal to wantParseErrorResponse field by field, with no
// second value following it. It refuses: an empty buffer, a record with no line
// ending, a second record on its own line, a second JSON value appended inside
// the same line (with or without a space in front of it), trailing bytes that
// cannot open a value, a rewritten error text or other declared field, and a
// key outside response's own fields. Trailing space, tab, and carriage
// return (\r) pass this check: the second Decode reports io.EOF for them
// and for a line feed, and for no other byte - the exempt set is exactly
// those four JSON whitespace runes, a whitelist, not the wider
// unicode.IsSpace class: vertical tab, form feed, NEL and NBSP are spaces
// under unicode yet fail this gate like any other byte. The line feed
// passes, yet the newline ends a record there and the two line checks own
// it, so a byte-level "nothing whatsoever may follow" claim restates it in a
// weaker place without catching any extra defect. Two named refusals carry
// their own mechanism: undeclared keys need DisallowUnknownFields because plain
// decoding drops unknown fields, and the second-value refusal needs the stream
// check because one Decode stops at the first value. Comparing
// decoded fields instead of one whole literal keeps the case honest when the
// message text itself changes.
func assertSingleParseErrorResponse(t *testing.T, stdout string) {
	t.Helper()
	if stdout == "" {
		t.Fatal("no response on stdout: the grace branch returned without answering the released line")
	}
	if !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("stdout %q does not end a complete record: the answer to the released line is not one line", stdout)
	}
	body := strings.TrimSuffix(stdout, "\n")
	if strings.Contains(body, "\n") {
		t.Fatalf("stdout holds %d records, want the single answer to the released line: %q",
			strings.Count(stdout, "\n"), stdout)
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	var got response
	if decodeErr := dec.Decode(&got); decodeErr != nil {
		t.Fatalf("stdout record %q is not one response as the agent declares it: %v", body, decodeErr)
	}
	if trailingErr := dec.Decode(new(json.RawMessage)); trailingErr != io.EOF {
		t.Fatalf("stdout record %q is followed by more data (second value decoded with err=%v, want io.EOF): "+
			"the released line is answered by exactly one record", body, trailingErr)
	}
	if want := wantParseErrorResponse(); got != want {
		t.Fatalf("stdout record = %+v, want %+v: the released line must be answered by the existing "+
			"parse-error path, not by a termination response written around handleLine",
			got, want)
	}
}

// wantParseErrorResponse is the response handleLine writes for probeLine:
// parseRequest falls through to its default branch and writeResponse emits the
// error with no id, op or done flag set.
func wantParseErrorResponse() response {
	return response{Error: msg.ReplUnknownCommand(probeLine)}
}
