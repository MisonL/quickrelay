package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/msg"
)

// Request is one REPL command. JSON lines carry the full form; the sugar
// forms "exec ...", "push ...", "pull ..." and "quit" are expanded locally.
type Request struct {
	Op     string `json:"op"`
	ID     uint64 `json:"id,omitempty"`
	Cmd    string `json:"cmd,omitempty"`
	Local  string `json:"local,omitempty"`
	Remote string `json:"remote,omitempty"`
	Force  bool   `json:"force,omitempty"`
	Fresh  bool   `json:"fresh,omitempty"`
}

type response struct {
	ID     uint64 `json:"id"`
	Op     string `json:"op,omitempty"`
	Done   bool   `json:"done"`
	Local  string `json:"local,omitempty"`
	Remote string `json:"remote,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Run reads REPL requests line by line until EOF or quit. Exec output is
// passed through as the host's raw JSON lines; push/pull/errors are answered
// with one JSON response line. It works the same over a pipe as a terminal.
//
// Reading stdin runs in its own goroutine so Run also returns when the session
// ends underneath it (a relay FrameClose or a transport failure) while the
// REPL is idle on a blocked stdin read. When Run returns, the reader is told
// to stop, so buffered lines are not handed over to nobody and the goroutine
// does not park on the line channel; a read already blocked inside in stays
// blocked until in yields, because Run does not own in and does not close it.
func (s *Session) Run(in io.Reader, out io.Writer) error {
	defer s.markRunEnded()
	stdin := newStdinReader(in)
	defer stdin.stopReading()

	for {
		select {
		case line, ok := <-stdin.lines:
			if !ok {
				return s.finishEOF(stdin.errc)
			}
			if s.handleLine(line, out) {
				return s.finishQuit()
			}
			if s.terminated.Load() {
				return ErrTerminated
			}
			if sessErr := s.takeSessionErr(); sessErr != nil {
				return sessErr
			}
		case <-s.ended:
			// Give the stdin reader a bounded moment to hand over a line it
			// already had (a piped script): those requests arrived before the
			// end and are answered first. An idle, blocked stdin produces
			// nothing and the REPL ends with the session. A line that is
			// answered here is closed with the same precedence as every other
			// exit - termination first, then any recorded session error, then a
			// normal end - so a SIGTERM still reports ErrTerminated even when
			// the relay's bye echo left an agent-quit error behind.
			select {
			case line, ok := <-stdin.lines:
				if !ok {
					return s.finishEOF(stdin.errc)
				}
				if s.handleLine(line, out) {
					return s.finishQuit()
				}
				if s.terminated.Load() {
					return ErrTerminated
				}
				if sessErr := s.takeSessionErr(); sessErr != nil {
					return sessErr
				}
			case <-time.After(sessionEndGrace):
			}
			return s.sessionEnd()
		}
	}
}

// stdinReader scans REPL input on its own goroutine and hands lines to Run.
// It exists so Run can return while a read on in is blocked (an idle
// terminal). stopReading makes the scanner stop before its next read and at
// its next hand-over: a read already blocked inside in still returns its line
// (which is handed over if the channel has room), but no further read is
// started after it. stopReading cannot interrupt a read blocked inside in
// (that would need closing in, which the caller owns), so it does not wait for
// the goroutine either.
//
// The input is read through a stopReader, so the stop check also covers a
// pending read that returns a partial line: the scanner would otherwise keep
// reading for the rest of that line and park in the next read.
type stdinReader struct {
	lines    chan string
	errc     chan error
	stop     chan struct{}
	stopOnce sync.Once
	// done is closed when the scan goroutine returns; tests wait on it to
	// prove the reader does not linger.
	done chan struct{}
}

func newStdinReader(in io.Reader) *stdinReader {
	r := &stdinReader{
		lines: make(chan string, 1),
		errc:  make(chan error, 1),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	go r.scan(&stopReader{inner: in, stop: r.stop})
	return r
}

// stopReader puts the stop check in front of every read of the REPL input.
// bufio.Scanner keeps reading until it holds a full line, so a read that was
// already pending when stopReading ran can return a partial line (no
// newline) and make the scanner start another read - the check in front of
// Scanner.Scan only runs between lines. Without this wrapper that next read
// would park in an input nobody owns any more.
type stopReader struct {
	inner io.Reader
	stop  <-chan struct{}
}

func (r *stopReader) Read(p []byte) (int, error) {
	select {
	case <-r.stop:
		return 0, io.EOF
	default:
	}
	return r.inner.Read(p)
}

// stopReading asks the scan goroutine to stop at the next chance. Safe to
// call more than once.
func (r *stdinReader) stopReading() {
	r.stopOnce.Do(func() { close(r.stop) })
}

func (r *stdinReader) scan(in io.Reader) {
	defer close(r.done)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for {
		// Check the stop before every read, not just before every hand-over:
		// a read that was already pending when stopReading ran can still
		// return a line, and starting the next read after that would park the
		// goroutine in a Read nobody owns any more (the caller may have closed
		// the terminal, or may never write again).
		select {
		case <-r.stop:
			return
		default:
		}
		if !scanner.Scan() {
			break
		}
		select {
		case r.lines <- scanner.Text():
		case <-r.stop:
			return
		}
	}
	// Deliver the scan error before closing lines so Run's EOF path finds it.
	select {
	case r.errc <- scanner.Err():
	case <-r.stop:
		return
	}
	close(r.lines)
}

// maxUsedRequestIDs bounds the request-ID window the REPL remembers for its
// duplicate refusal. IDs travel with individual requests and a retry arrives
// soon after the original, so keeping the most recent IDs covers the real
// retries while a long session's memory stays fixed. A retry of an ID that
// has already fallen out of the window is executed again.
const maxUsedRequestIDs = 1024

// usedIDWindow is a bounded FIFO set of the most recently used request IDs.
// The zero value is ready to use; callers hold Session.mu.
type usedIDWindow struct {
	ids  map[uint64]struct{}
	ring []uint64
	next int
}

// used reports whether id is in the window.
func (w *usedIDWindow) used(id uint64) bool {
	_, ok := w.ids[id]
	return ok
}

// add records id, evicting the oldest entry once the window is full.
func (w *usedIDWindow) add(id uint64) {
	if w.ids == nil {
		w.ids = make(map[uint64]struct{}, maxUsedRequestIDs)
		w.ring = make([]uint64, maxUsedRequestIDs)
	}
	if len(w.ids) == maxUsedRequestIDs {
		delete(w.ids, w.ring[w.next])
	}
	w.ids[id] = struct{}{}
	w.ring[w.next] = id
	w.next = (w.next + 1) % maxUsedRequestIDs
}

// sessionEndGrace bounds how long an ended session waits for an already-read
// stdin line before reporting the session end.
const sessionEndGrace = 50 * time.Millisecond

// handleLine parses and runs one REPL input line, reporting quit/exit.
func (s *Session) handleLine(line string, out io.Writer) (quit bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	req, quit, err := parseRequest(line)
	if err != nil {
		writeResponse(out, response{Error: err.Error()})
		return false
	}
	if quit {
		return true
	}
	s.dispatch(req, out)
	return false
}

// finishEOF ends Run on stdin EOF: an orderly end of input, unless the session
// already ended underneath it (then that failure is reported) or stdin failed.
func (s *Session) finishEOF(scanErr <-chan error) error {
	if err := <-scanErr; err != nil {
		return err
	}
	if s.terminated.Load() {
		return ErrTerminated
	}
	if sessErr := s.takeSessionErr(); sessErr != nil {
		return sessErr
	}
	s.sendBye()
	return nil
}

// finishQuit ends Run on quit/exit; a transport failure earlier in the session
// survives the explicit quit. The relay's echo of our own bye (agent-quit) or a
// bare relay-closed is not a failure.
func (s *Session) finishQuit() error {
	s.sendBye()
	if err := s.takeSessionErr(); err != nil {
		var closed *SessionClosedError
		if errors.As(err, &closed) && (closed.Reason == "agent-quit" || closed.Reason == "relay-closed") {
			return nil
		}
		return err
	}
	return nil
}

// sessionEnd renders the reason Run stops when the session ended underneath
// the REPL. SIGTERM is a normal end (ErrTerminated); a relay close or transport
// failure is reported as its own error.
func (s *Session) sessionEnd() error {
	if s.terminated.Load() {
		return ErrTerminated
	}
	if sessErr := s.takeSessionErr(); sessErr != nil {
		return sessErr
	}
	return nil
}

// dispatch handles one request. The agent assigns a missing id and refuses
// an explicit id that was already used, so a client retry cannot silently
// execute a command twice. The remembered ids are bounded (usedIDWindow): a
// retry that arrives after more than maxUsedRequestIDs later requests is
// executed again.
func (s *Session) dispatch(req Request, out io.Writer) {
	s.mu.Lock()
	if req.ID == 0 {
		s.seq++
		req.ID = s.seq
	} else if req.ID > s.seq {
		s.seq = req.ID
	}
	if s.usedIDs.used(req.ID) {
		s.mu.Unlock()
		writeResponse(out, response{ID: req.ID, Op: req.Op, Done: true, Error: msg.ReplDuplicateRequestID()})
		return
	}
	s.usedIDs.add(req.ID)
	s.mu.Unlock()

	switch req.Op {
	case "exec":
		if req.Cmd == "" {
			writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: msg.ReplMissingCmd()})
			return
		}
		if _, err := s.execWithID(req.ID, req.Cmd, s.Fresh || req.Fresh, out); err != nil {
			var hostErr *commandError
			if errors.As(err, &hostErr) {
				// The host's {id,error} line was already streamed.
				return
			}
			if errors.Is(err, ErrCommandTooLong) {
				// A local refusal, not a transport failure: name the limit and
				// keep the session open.
				writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: msg.AgentCommandTooLongHint()})
				return
			}
			if errors.Is(err, ErrInterrupted) {
				writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: msg.ReplInterruptedCmd()})
				return
			}
			if errors.Is(err, ErrTerminated) {
				// SIGTERM ended the session; Run reports it and main exits 0
				// without a failure line for the command.
				return
			}
			writeResponse(out, response{ID: req.ID, Op: "exec", Done: true, Error: msg.ReplTransferError(err)})
			s.setSessionErr(err)
		}
	case "push", "pull":
		var err error
		if req.Local == "" || req.Remote == "" {
			writeResponse(out, response{ID: req.ID, Op: req.Op, Done: true, Error: msg.ReplMissingPaths()})
			return
		}
		if req.Op == "push" {
			err = s.Push(req.Local, req.Remote, req.Force)
		} else {
			err = s.Pull(req.Remote, req.Local, req.Force)
		}
		if errors.Is(err, ErrTerminated) {
			// SIGTERM ended the session mid-transfer; Run reports the
			// termination without a failure line for the transfer.
			return
		}
		resp := response{ID: req.ID, Op: req.Op, Done: true, Local: req.Local, Remote: req.Remote}
		if err != nil {
			if errors.Is(err, ErrInterrupted) {
				resp.Error = msg.ReplInterruptedTransfer()
			} else {
				resp.Error = err.Error()
			}
		}
		writeResponse(out, resp)
	default:
		writeResponse(out, response{ID: req.ID, Done: true, Error: msg.ReplUnknownOp(req.Op)})
	}
}

// parseRequest accepts a JSON request line or a one-line sugar command.
func parseRequest(line string) (req Request, quit bool, err error) {
	if strings.HasPrefix(line, "{") {
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return Request{}, false, errors.New(msg.ReplBadJSON(err))
		}
		if req.Op == "quit" || req.Op == "exit" {
			return Request{}, true, nil
		}
		return req, false, nil
	}
	fields := strings.Fields(line)
	switch fields[0] {
	case "quit", "exit":
		return Request{}, true, nil
	case "exec":
		return Request{Op: "exec", Cmd: strings.TrimSpace(strings.TrimPrefix(line, "exec"))}, false, nil
	case "push", "pull":
		args := fields[1:]
		force := false
		if len(args) > 0 && args[len(args)-1] == "--force" {
			force = true
			args = args[:len(args)-1]
		}
		if len(args) != 2 {
			return Request{}, false, errors.New(msg.ReplTransferUsage(fields[0]))
		}
		if fields[0] == "push" {
			return Request{Op: "push", Local: args[0], Remote: args[1], Force: force}, false, nil
		}
		return Request{Op: "pull", Local: args[1], Remote: args[0], Force: force}, false, nil
	default:
		return Request{}, false, errors.New(msg.ReplUnknownCommand(fields[0]))
	}
}

func writeResponse(w io.Writer, resp response) {
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_, _ = w.Write(raw)
}
