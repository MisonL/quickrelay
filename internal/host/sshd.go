package host

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/msg"
)

// Options configure the embedded SSH server.
type Options struct {
	// SessionTTL is a fallback when the relay does not provide a deadline.
	SessionTTL time.Duration
	// SFTP handles the sftp subsystem when set. The session audit gate is
	// passed in so push/pull transfers are audited with the same
	// durable-before-transfer backpressure as commands.
	SFTP func(ctx context.Context, ch ssh.Channel, audit FileAuditor) error
	// AuditTimeout bounds the wait for a relay ack, and the two timeouts have
	// different consequences: a start that waits this long for the previous
	// result's ack is refused without pausing the session, while a start or
	// result acknowledgement that times out pauses commands and file
	// transfers.
	AuditTimeout time.Duration
	// Logger receives diagnostic output; defaults to io.Discard.
	Logger *log.Logger
}

// persistentShell is one long-lived shell process shared by all commands of
// a session, so cwd and environment survive between exec calls. Each output
// pipe is read by a linePump, which lets a command consume lines while a
// timer flushes small batches without blocking on the pipe itself.
type persistentShell struct {
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	stdout      *bufio.Reader
	stderr      *bufio.Reader
	stdoutLines *linePump
	stderrLines *linePump
	// releaseConsoleCP gives back the console output code page lease taken
	// before the shell started: the PowerShell wrapper switches the shared
	// console to UTF-8, so the host puts the original value back once the
	// child is gone. It is a no-op on POSIX.
	releaseConsoleCP func()
	// reaped records that the shell's process has been waited for, so the
	// teardown does not wait for it twice.
	reaped atomic.Bool
}

// Output batching keeps the frame rate of a command that prints one short
// line at a time from turning into one relay frame per line. A batch is
// flushed at 32 KiB or after a short idle interval, whichever comes first, so
// interactive output still appears promptly.
const (
	hostOutputBatchBytes    = 32 << 10
	hostOutputFlushInterval = 5 * time.Millisecond
	// hostOutputChunkBytes bounds the pump independent of newlines: a line
	// longer than this is emitted in chunks, so a command that prints megabytes
	// without a newline cannot grow host memory with the size of its output.
	hostOutputChunkBytes = 16 << 10
)

// outputLine is one read from an output pipe, or the terminal read error.
// line marks data as one whole '\n'-terminated line that starts at a line
// boundary; only such an item can be the host sentinel. Chunks of an
// over-long line arrive with line false.
type outputLine struct {
	data []byte
	err  error
	line bool
}

// linePump reads one pipe into a channel so the consumer can select on a
// flush timer. Closing stop releases a pump blocked on a send when the shell
// is torn down; the channel is always closed so an err-only stream ends the
// consumer's range as well.
//
// The handoff is unbuffered on purpose. A buffered queue multiplies the memory
// a stalled consumer can pin: with a depth of N, every item costs N times its
// size. Handing over one item at a time, and capping every item at
// hostOutputChunkBytes regardless of where newlines fall, bounds the pump to a
// couple of chunks (the one it is trying to deliver and the one it is
// assembling) and lets the stalled reader backpressure the shell process
// instead of growing host memory.
//
// Line semantics are kept for short lines: a complete line up to the chunk
// size is delivered as one item with line set, which is what the sentinel
// check needs. A longer line is cut into line=false chunks; the newline that
// ends it closes the last chunk at a line boundary and the next line is whole
// again.
type linePump struct {
	ch   chan outputLine
	stop chan struct{}
	once sync.Once
}

func startLinePump(r *bufio.Reader) *linePump {
	p := &linePump{ch: make(chan outputLine), stop: make(chan struct{})}
	go func() {
		defer close(p.ch)
		tmp := make([]byte, hostOutputChunkBytes)
		var pending []byte
		atLineStart := true
		emit := func(data []byte, line bool) bool {
			select {
			case p.ch <- outputLine{data: data, line: line}:
				return true
			case <-p.stop:
				return false
			}
		}
		// drain emits every complete item pending holds; the remainder (a
		// partial line shorter than a chunk) waits for the next read. A cut is
		// only ever made where no newline falls inside it, so a line that fits
		// in one item is never split across two.
		drain := func() bool {
			for len(pending) > 0 {
				i := bytes.IndexByte(pending, '\n')
				if atLineStart {
					switch {
					case i >= 0 && i+1 <= hostOutputChunkBytes:
						// a whole line that fits: the only shape the sentinel
						// check sees
						chunk := pending[:i+1]
						rest := append([]byte(nil), pending[i+1:]...)
						if !emit(chunk, true) {
							return false
						}
						pending = rest
					case i >= 0 || len(pending) >= hostOutputChunkBytes:
						// the line is longer than a chunk: cut a piece that is
						// known to hold no newline (the first one, if any, lies
						// beyond the cut), so the rest starts mid-line
						chunk := pending[:hostOutputChunkBytes]
						rest := append([]byte(nil), pending[hostOutputChunkBytes:]...)
						if !emit(chunk, false) {
							return false
						}
						pending = rest
						atLineStart = false
					default:
						return true // short partial line: wait for its newline
					}
					continue
				}
				// Mid a line longer than a chunk: pieces end where a newline
				// closes the line, otherwise at the chunk boundary.
				switch {
				case i >= 0 && i+1 <= hostOutputChunkBytes:
					chunk := pending[:i+1]
					rest := append([]byte(nil), pending[i+1:]...)
					if !emit(chunk, false) {
						return false
					}
					pending = rest
					atLineStart = true
				case len(pending) >= hostOutputChunkBytes:
					chunk := pending[:hostOutputChunkBytes]
					rest := append([]byte(nil), pending[hostOutputChunkBytes:]...)
					if !emit(chunk, false) {
						return false
					}
					pending = rest
				default:
					return true // short tail of a long line: wait for more
				}
			}
			return true
		}
		for {
			n, err := r.Read(tmp)
			if n > 0 {
				pending = append(pending, tmp[:n]...)
				if !drain() {
					return
				}
			}
			if err != nil {
				if len(pending) > 0 {
					if !emit(pending, atLineStart) {
						return
					}
					pending = nil
				}
				select {
				case p.ch <- outputLine{err: err}:
				case <-p.stop:
				}
				return
			}
		}
	}()
	return p
}

func (p *linePump) close() { p.once.Do(func() { close(p.stop) }) }

// flushOutput emits one accumulated batch as a single JSON response.
func flushOutput(enc *jsonLineWriter, id uint64, stderr bool, buf *bytes.Buffer) {
	if buf.Len() == 0 {
		return
	}
	resp := shellResponse{ID: id}
	if stderr {
		resp.Stderr = buf.String()
	} else {
		resp.Stdout = buf.String()
	}
	buf.Reset()
	_ = enc.encode(resp)
}

// shellRequest is one JSON-line command request from the agent over the SSH
// shell channel. The cmd string may contain newlines; it is never split.
type shellRequest struct {
	ID    uint64 `json:"id"`
	Cmd   string `json:"cmd"`
	Fresh bool   `json:"fresh,omitempty"`
}

// shellResponse is one JSON-line reply. Output is streamed with done=false;
// the final line carries done=true and the real exit code.
type shellResponse struct {
	ID     uint64 `json:"id"`
	Done   bool   `json:"done"`
	Stdout string `json:"stdout_tail,omitempty"`
	Stderr string `json:"stderr_tail,omitempty"`
	Exit   int    `json:"exit"`
	Error  string `json:"error,omitempty"`
}

// requestRecord is the per-session idempotency entry for one command id. A
// retry with the same fingerprint waits for or replays the recorded result;
// a different fingerprint is refused before any execution.
type requestRecord struct {
	fingerprint [32]byte
	done        chan struct{}
	exit        int
	errText     string
	completed   bool
}

type sshService struct {
	ctx   context.Context
	uuid  string
	opts  Options
	log   *log.Logger
	audit *auditGate

	procMu sync.Mutex
	procs  map[*exec.Cmd]struct{}
	dead   bool
	// scopes keeps the reclamation handles of commands that ended on their own
	// while the session was still live, so what they left behind is reclaimed at
	// session teardown (Windows job objects; a no-op elsewhere).
	scopes commandScopes

	reqMu       sync.Mutex
	highWater   uint64
	inflight    int
	results     map[uint64]*requestRecord
	resultOrder []uint64
}

// Serve waits for the approved agent key, then runs an SSH server over the
// WebSocket byte stream. The host key is the temporary key announced in the
// hello frame, and the only authorized client key is the one the relay
// forwarded. Either side disconnecting tears the session down.
func Serve(ctx context.Context, conn *Conn, opts Options) error {
	logger := opts.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	approval, err := conn.WaitApproved(ctx)
	if err != nil {
		return err
	}
	authorized, _, _, _, err := ssh.ParseAuthorizedKey([]byte(approval.Pubkey))
	if err != nil {
		return msg.HostParseAgentKey(err)
	}

	// parent keeps the caller's context so a Ctrl-C stays distinguishable
	// from the session's own deadline. A deadline already in the past fires
	// immediately.
	parent := ctx
	var deadline time.Time
	if !approval.Deadline.IsZero() {
		deadline = approval.Deadline
	} else if opts.SessionTTL > 0 {
		deadline = time.Now().Add(opts.SessionTTL)
	}
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	if notice := shellFallbackNotice(); notice != "" {
		logger.Printf("host: %s", notice)
		if conn.ui != nil {
			conn.ui.ShowStatus(notice)
		}
	}
	if conn.ui != nil {
		if deadline.IsZero() {
			conn.ui.ShowStatus(msg.HostAgentJoined())
		} else {
			conn.ui.ShowStatus(msg.HostAgentJoinedUntil(deadline.Local().Format("15:04")))
		}
	}

	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !equalPublicKeys(key, authorized) {
				return nil, msg.HostUnauthorizedKey()
			}
			return nil, nil
		},
	}
	serverConfig.AddHostKey(conn.HostKey())

	audit := newAuditGate(conn, opts.AuditTimeout)
	audit.onPause = func(reason string) {
		logger.Printf("host: %s", reason)
		if conn.ui != nil {
			conn.ui.ShowStatus(reason)
		}
	}

	sshConn, chans, reqs, err := ssh.NewServerConn(conn.Stream(), serverConfig)
	if err != nil {
		return handshakeFailure(conn, ctx, parent, deadline, err)
	}
	defer sshConn.Close()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	go audit.RunAcks(runCtx)

	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-runCtx.Done():
			_ = sshConn.Close()
		case <-stopped:
		}
	}()

	svc := &sshService{
		ctx:     runCtx,
		uuid:    randomUUID(),
		opts:    opts,
		log:     logger,
		audit:   audit,
		procs:   make(map[*exec.Cmd]struct{}),
		results: make(map[uint64]*requestRecord),
	}
	// A dead SSH connection or an expired/session-wide context kills the
	// currently running process tree before the channel handlers can hang
	// on a blocked pipe read.
	go func() {
		_ = sshConn.Wait()
		cancelRun()
		svc.killActive()
	}()
	go func() {
		<-runCtx.Done()
		svc.killActive()
	}()
	// On Windows a console-window close (or Ctrl-C on the console) does not
	// raise a catchable Go signal, so the platform hook kills the tracked
	// process tree before the OS tears the process down. On POSIX this is a
	// no-op: SIGHUP/SIGINT/SIGTERM cancel the context instead.
	stopConsoleHook := installConsoleCloseHook(svc.killActive)
	defer stopConsoleHook()
	go ssh.DiscardRequests(reqs)
	var wg sync.WaitGroup
	for newCh := range chans {
		wg.Add(1)
		go func(newCh ssh.NewChannel) {
			defer wg.Done()
			svc.handleChannel(newCh)
		}(newCh)
	}
	wg.Wait()
	if !deadline.IsZero() && errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil {
		return ErrSessionExpired
	}
	return nil
}

func equalPublicKeys(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
}

// handshakeSettleWait bounds how long a handshake that failed on a closed
// stream waits for the close reason the relay sent just before the stream
// ended. It only applies to transport endings, so a key or protocol failure
// is reported without delay.
const handshakeSettleWait = 500 * time.Millisecond

// handshakeFailure classifies a failed SSH handshake. The relay sends its
// close frame before it closes the stream, but the two can reach the host in
// either order; if the session was closed or its deadline passed, the end is
// normal and carries the reason, otherwise the handshake error is real and
// must not be hidden (a wrong key or a protocol error stays a failure).
func handshakeFailure(conn *Conn, ctx, parent context.Context, deadline time.Time, handshakeErr error) error {
	if parent.Err() != nil {
		// The user interrupted the session; main keeps the generic line.
		return msg.HostSSHHandshake(handshakeErr)
	}
	cause := conn.Err()
	if cause == nil && streamEnded(handshakeErr) {
		cause = conn.ErrAfter(handshakeSettleWait)
	}
	var closed *RelayCloseError
	if errors.As(cause, &closed) {
		return fmt.Errorf("%w: %w", ErrHandshakeEnded, closed)
	}
	if !deadline.IsZero() && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrHandshakeEnded, ErrSessionExpired)
	}
	return msg.HostSSHHandshake(handshakeErr)
}

// streamEnded reports whether a handshake error comes from the transport
// closing rather than from the SSH protocol itself.
func streamEnded(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

func randomUUID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("host: crypto/rand unavailable: %v", err))
	}
	return hex.EncodeToString(buf)
}

func (s *sshService) handleChannel(newCh ssh.NewChannel) {
	if s.isDead() {
		_ = newCh.Reject(ssh.ConnectionFailed, "session closed")
		return
	}
	if newCh.ChannelType() != "session" {
		_ = newCh.Reject(ssh.UnknownChannelType, "only session channels are supported")
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		return
	}
	defer ch.Close()

	for req := range reqs {
		switch req.Type {
		case "shell":
			if err := req.Reply(true, nil); err != nil {
				return
			}
			s.runShell(ch)
			return
		case "subsystem":
			var payload struct{ Name string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			if payload.Name == "sftp" && s.opts.SFTP != nil {
				if err := req.Reply(true, nil); err != nil {
					return
				}
				if err := s.opts.SFTP(s.ctx, ch, s.audit); err != nil {
					s.log.Printf("host: sftp subsystem ended: %v", err)
				}
				return
			}
			_ = req.Reply(false, nil)
		case "pty-req":
			_ = req.Reply(false, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// runShell reads JSON-line requests from the SSH shell channel and replies
// with JSON-line responses. Every command passes the two-phase audit gate
// before it is allowed to execute.
// trackActive records one process group owned by this session. Every shell
// channel (and each fresh exec) is tracked, so teardown kills all of them,
// not just the most recent one.
func (s *sshService) trackActive(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	s.procMu.Lock()
	if s.dead {
		s.procMu.Unlock()
		killProcessTree(cmd)
		return
	}
	s.procs[cmd] = struct{}{}
	s.procMu.Unlock()
}

func (s *sshService) clearActive(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	s.procMu.Lock()
	delete(s.procs, cmd)
	s.procMu.Unlock()
	// The command is no longer tracked, but what it started may still be
	// running: hand its reclamation scope to the session instead of dropping it,
	// so a leftover is reclaimed at teardown rather than left behind forever.
	s.scopes.detach(cmd)
}

// killActive atomically forbids new tracked processes and kills every process
// group recorded for this session. It never waits for the processes; the
// channel handlers reap them through Wait.
func (s *sshService) killActive() {
	s.procMu.Lock()
	s.dead = true
	procs := make([]*exec.Cmd, 0, len(s.procs))
	for cmd := range s.procs {
		procs = append(procs, cmd)
	}
	s.procs = make(map[*exec.Cmd]struct{})
	s.procMu.Unlock()
	for _, cmd := range procs {
		killProcessTree(cmd)
	}
	// Commands that finished earlier in the session can still have processes
	// running. Whether teardown reaches them is platform-specific: on Windows the
	// command's job handle was kept open by detach precisely for this, so
	// releaseAll terminates those leftovers now (nothing a session started outlives
	// it there, apart from the CreateProcess-to-join window documented in
	// docs/known-limitations.md). On POSIX commandScopes is empty - a finished
	// command is no longer in procs, so the group kill above never names it and its
	// same-group leftovers outlive the session; that gap is registered in
	// docs/known-limitations.md rather than closed here.
	s.scopes.releaseAll()
}

func (s *sshService) isDead() bool {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	return s.dead
}

func (s *sshService) runShell(ch ssh.Channel) {
	enc := &jsonLineWriter{w: ch}
	reader := bufio.NewReader(ch)

	// A dedicated reader owns reads from the channel so an in-flight command can
	// notice the peer closing it (agent interrupt) without racing reads. readDone
	// closes once the channel reaches EOF or fails.
	input := make(chan []byte)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			line, err := reader.ReadBytes('\n')
			if len(line) > 0 {
				select {
				case input <- line:
				case <-s.ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	var sh *persistentShell
	var currentID atomic.Uint64
	startShell := func() error {
		if sh != nil {
			return nil
		}
		started, err := startPersistentShell()
		if err != nil {
			return err
		}
		sh = started
		s.trackActive(started.cmd)
		started.stdoutLines = startLinePump(started.stdout)
		started.stderrLines = startLinePump(started.stderr)
		go s.pumpStderr(enc, started.stderrLines, &currentID)
		return nil
	}
	defer func() {
		if sh != nil {
			s.stopPersistentShell(sh)
		}
	}()

	for {
		if s.ctx.Err() != nil || s.isDead() {
			return
		}
		select {
		case <-readDone:
			return
		case line := <-input:
			trimmed := string(line)
			if len(trimmed) > 0 {
				var req shellRequest
				if jsonErr := json.Unmarshal(line, &req); jsonErr != nil {
					_ = enc.encode(shellResponse{Error: msg.HostCmdBadJSON()})
				} else if req.ID == 0 || req.Cmd == "" {
					_ = enc.encode(shellResponse{ID: req.ID, Error: msg.HostCmdNeedsIDAndCmd()})
				} else {
					s.handleShellRequest(enc, req, &sh, startShell, &currentID, readDone)
				}
			}
		}
	}
}

// shellReapTimeout bounds how long the host waits for a killed shell's pipes
// to be released. A child stuck in a syscall the kernel cannot interrupt never
// exits, and the teardown must not wedge on it.
const shellReapTimeout = 2 * time.Second

// reap releases the parent's ends of the shell's pipes. exec.Cmd.Wait is the
// only thing that closes them; without it the descriptors stay open until the
// garbage collector finalises the os.File values, so every killed session
// leaks file descriptors until a GC happens to run. The wait runs in its own
// goroutine because a child stuck in an uninterruptible syscall never exits.
//
// The result is reapCommand's, plus one case of its own: when the reaped flag
// was already set, this call did not wait and no waiter here is running. Some
// other path owns the single Wait for this shell — waitExit after the shell
// ended on its own, or the reap call that won the flag first — and
// cmd.ProcessState is final only once that owner's Wait has returned, which
// this call cannot tell from here.
func (sh *persistentShell) reap() bool {
	if sh.cmd == nil {
		return false
	}
	if !sh.reaped.CompareAndSwap(false, true) {
		return false
	}
	return reapCommand(sh.cmd, shellReapTimeout)
}

// waitExit waits for a shell that ended on its own and reports its exit
// status. It reuses the reap flag: a successful wait has already released the
// pipes, so the teardown must not wait a second time.
func (sh *persistentShell) waitExit() error {
	if sh.cmd == nil {
		return nil
	}
	if !sh.reaped.CompareAndSwap(false, true) {
		return nil
	}
	return sh.cmd.Wait()
}

// reapCommand waits for a killed command so the parent's ends of its pipes
// are closed. The wait is bounded: a process stuck in a syscall the kernel
// cannot interrupt never exits, and the caller must not hang on it.
//
// true means this call's Wait returned within the budget: the command is
// reaped and cmd.ProcessState is final, so the caller may read it.
//
// false means one of two different things, and they differ in who owns the
// wait and what may be read:
//   - Nothing to wait for: cmd or cmd.Process is nil, so the command was never
//     started. No goroutine was launched, nobody is reaping, and
//     cmd.ProcessState stays nil forever; a caller must treat this as "no
//     status exists", not as "wait a bit longer".
//   - Budget exhausted: the background goroutine is still inside cmd.Wait and
//     it is the one that writes cmd.ProcessState. Reading the field now is a
//     data race, and waiting again would break the single-Wait contract, so
//     the caller must leave both the process and its state alone.
//
// persistentShell.reap adds a third false of its own, where the wait was
// claimed by another path.
func reapCommand(cmd *exec.Cmd, timeout time.Duration) bool {
	if cmd == nil || cmd.Process == nil {
		return false
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// stopPersistentShell tears down a live persistent shell when its channel
// ends: the pumps stop, the process tree is killed, and the console output
// code page the PowerShell wrapper switched to UTF-8 is put back (a no-op for
// POSIX shells, where there is no such code page). It reports whether the
// shell was reaped within the reap budget (sh.reap's result).
func (s *sshService) stopPersistentShell(sh *persistentShell) bool {
	// The pumps are attached by the session loop, not by startPersistentShell,
	// so a shell that never reached the loop has none to close.
	if sh.stdoutLines != nil {
		sh.stdoutLines.close()
	}
	if sh.stderrLines != nil {
		sh.stderrLines.close()
	}
	killProcessTree(sh.cmd)
	// The kill leaves the process unreaped; this is the one reap, and it is
	// also what closes the parent's ends of the shell's pipes.
	reaped := sh.reap()
	s.clearActive(sh.cmd)
	if sh.releaseConsoleCP != nil {
		sh.releaseConsoleCP()
	}
	_ = sh.stdin.Close()
	return reaped
}

// retirePersistentShell cleans up a persistent shell that ended on its own (a
// command ran `exit N`). The process is already reaped, so nothing is killed;
// the pumps, the active-process entry and the console output code page the
// PowerShell wrapper switched are released.
func (s *sshService) retirePersistentShell(sh *persistentShell) {
	if sh.stdoutLines != nil {
		sh.stdoutLines.close()
	}
	if sh.stderrLines != nil {
		sh.stderrLines.close()
	}
	sh.reap()
	s.clearActive(sh.cmd)
	if sh.releaseConsoleCP != nil {
		sh.releaseConsoleCP()
	}
}

func commandFingerprint(req shellRequest) [32]byte {
	h := sha256.New()
	h.Write([]byte(req.Cmd))
	h.Write([]byte{0})
	if req.Fresh {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// requestAdmission is the result of checking one command id against the
// session's used-id watermark and its bounded result window.
type requestAdmission int

const (
	admitNew requestAdmission = iota
	admitReplay
	admitConflict
	admitStale
	admitBusy
)

// maxInflightRequests bounds requests whose execution has not completed. A
// peer that opens many shell channels and never lets them finish cannot grow
// the per-session request state beyond this plus the replay window.
const maxInflightRequests = 64

// beginRequest admits a command id. The watermark is monotonic: an id at or
// below the highest id ever accepted is never executed again. Inside the
// bounded result window an identical retry replays the recorded outcome; a
// different fingerprint is a conflict; an id older than the window is stale
// and rejected.
func (s *sshService) beginRequest(req shellRequest) (*requestRecord, requestAdmission) {
	fp := commandFingerprint(req)
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if req.ID <= s.highWater {
		rec, ok := s.results[req.ID]
		if !ok {
			return nil, admitStale
		}
		if rec.fingerprint != fp {
			return nil, admitConflict
		}
		return rec, admitReplay
	}
	if s.inflight >= maxInflightRequests {
		// Rejected before the watermark moves or a record is allocated, so
		// the same id can be retried after capacity frees up.
		return nil, admitBusy
	}
	s.highWater = req.ID
	s.inflight++
	rec := &requestRecord{fingerprint: fp, done: make(chan struct{})}
	s.results[req.ID] = rec
	s.resultOrder = append(s.resultOrder, req.ID)
	s.evictLocked()
	return rec, admitNew
}

// evictLocked keeps the replay window bounded. Only completed records are
// evicted; the high-water mark still refuses evicted ids, so eviction can
// never make an old command executable again.
func (s *sshService) evictLocked() {
	const maxRequests = 256
	if len(s.resultOrder) <= maxRequests {
		return
	}
	order := s.resultOrder[:0]
	dropped := 0
	for _, id := range s.resultOrder {
		rec := s.results[id]
		if dropped < len(s.resultOrder)-maxRequests && rec != nil && rec.completed {
			delete(s.results, id)
			dropped++
			continue
		}
		order = append(order, id)
	}
	s.resultOrder = order
}

func (s *sshService) completeRequest(rec *requestRecord, exit int, errText string) {
	s.reqMu.Lock()
	if rec.completed {
		s.reqMu.Unlock()
		return
	}
	rec.completed = true
	s.inflight--
	if s.inflight < 0 {
		s.inflight = 0
	}
	rec.exit = exit
	rec.errText = errText
	close(rec.done)
	s.reqMu.Unlock()
}

func (s *sshService) handleShellRequest(enc *jsonLineWriter, req shellRequest, sh **persistentShell, startShell func() error, currentID *atomic.Uint64, readDone <-chan struct{}) {
	if s.ctx.Err() != nil || s.isDead() {
		return
	}
	rec, admission := s.beginRequest(req)
	switch admission {
	case admitConflict:
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: -1, Error: msg.HostCmdReplayConflict()})
		return
	case admitStale:
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: -1, Error: msg.HostCmdReplayStale()})
		return
	case admitBusy:
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: -1, Error: msg.HostCmdTooManyPending()})
		return
	}
	if admission == admitReplay {
		// Retry of an id we have seen: replay without executing.
		select {
		case <-rec.done:
		case <-s.ctx.Done():
			return
		case <-readDone:
			return
		}
		s.reqMu.Lock()
		exit, errText := rec.exit, rec.errText
		s.reqMu.Unlock()
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: exit, Error: errText})
		return
	}

	auditErr := s.audit.startCommand(s.ctx, req.ID, req.Cmd)
	if auditErr != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: -1, Error: msg.HostCmdNotExecuted(auditErr.Error())})
		s.completeRequest(rec, -1, auditErr.Error())
		return
	}
	exit := -1
	errText := ""
	aborted := false
	if req.Fresh {
		exit, aborted = s.runFresh(req, enc, readDone)
	} else {
		if err := startShell(); err != nil {
			_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
			exit = 127
			errText = err.Error()
		} else {
			currentID.Store(req.ID)
			var alive bool
			exit, alive, aborted = s.runPersistent(req, *sh, enc, readDone)
			currentID.Store(0)
			if !alive {
				s.retirePersistentShell(*sh)
				*sh = nil
			}
		}
	}
	// A command aborted because the shell channel closed (agent interrupt or
	// disconnect) has no trustworthy exit code, so no completed exit code is
	// reported. While the session is still alive the command must still be
	// settled: report an unknown result with a reason so the relay clears the
	// pending start record. Leaving it to the relay's close sweep makes every
	// interrupt leak one pending record, and after 64 of them the relay
	// refuses every later start, which hard-pauses the whole session. When
	// the session itself is ending the close sweep owns the unknown result.
	if aborted {
		if s.ctx.Err() == nil && !s.isDead() {
			s.audit.resultAbortedAfterRelease(s.ctx, req.ID, "命令被中断", func() {
				s.completeRequest(rec, exit, errText)
			})
		} else {
			s.completeRequest(rec, exit, errText)
		}
		return
	}
	// Register the pending result before releasing the in-flight slot: a new
	// command admitted by the freed slot must wait for this result's ack
	// instead of sending its start ahead of it.
	if s.ctx.Err() == nil && !s.isDead() {
		s.audit.resultAfterRelease(s.ctx, req.ID, exit, func() {
			s.completeRequest(rec, exit, errText)
		})
		return
	}
	s.completeRequest(rec, exit, errText)
}

// pumpStderr streams the persistent shell's stderr in batches owned by the
// command that is running when they arrive. A batch spanning a command
// boundary is flushed under the old id, and bytes that arrive while no
// command is active are dropped, matching the previous unlabelled background
// output behaviour.
func (s *sshService) pumpStderr(enc *jsonLineWriter, lines *linePump, currentID *atomic.Uint64) {
	ticker := time.NewTicker(hostOutputFlushInterval)
	defer ticker.Stop()
	var buf bytes.Buffer
	var id uint64
	flush := func() {
		if buf.Len() == 0 {
			return
		}
		if id != 0 {
			_ = enc.encode(shellResponse{ID: id, Stderr: buf.String()})
		}
		buf.Reset()
	}
	for {
		select {
		case res, ok := <-lines.ch:
			if !ok {
				flush()
				return
			}
			cur := currentID.Load()
			if cur != id {
				flush()
				id = cur
			}
			if len(res.data) > 0 && id != 0 {
				// The host-owned sentinel must never reach the agent. It
				// normally travels on fd 9 (a duplicate of the original
				// stdout), so this only catches a shell that routed it to
				// stderr anyway. Chunks of an over-long line are not a line, so
				// they are forwarded as they are.
				sentinel := res.line
				if sentinel {
					_, _, sentinel = parseSentinelLine(string(res.data), s.uuid)
				}
				if !sentinel {
					buf.Write(res.data)
					if buf.Len() >= hostOutputBatchBytes {
						flush()
					}
				}
			}
			if res.err != nil {
				flush()
				return
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (s *sshService) runPersistent(req shellRequest, sh *persistentShell, enc *jsonLineWriter, readDone <-chan struct{}) (exit int, alive, aborted bool) {
	if _, err := io.WriteString(sh.stdin, wrapShellCommand(req.Cmd, s.uuid, req.ID)+"\n"); err != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: msg.HostCmdWriteShell(err)})
		return 127, false, false
	}
	var out bytes.Buffer
	// The wrapper writes a framing newline before the sentinel so a command
	// whose output lacks a trailing newline still ends on its own line. Hold
	// back the last newline of the output until we know whether the sentinel
	// follows: when it does, that newline is the wrapper's framing and is
	// dropped (so `echo hello` stays "hello\n" and `printf abc` stays "abc");
	// when more output or EOF arrives, it is genuine output and is emitted
	// before the next bytes (so a command that ends with a blank line keeps
	// it).
	heldNewline := false
	flush := func() { flushOutput(enc, req.ID, false, &out) }
	flushHeld := func() {
		if heldNewline {
			out.WriteByte('\n')
			heldNewline = false
		}
	}
	writeData := func(data []byte) {
		flushHeld()
		if len(data) > 0 && data[len(data)-1] == '\n' {
			out.Write(data[:len(data)-1])
			heldNewline = true
			return
		}
		out.Write(data)
	}
	ticker := time.NewTicker(hostOutputFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case res, ok := <-sh.stdoutLines.ch:
			if !ok {
				flushHeld()
				flush()
				// A command such as "exit 3" terminates the shell itself. Report
				// the shell's own exit status; the next request starts a new one.
				code := exitCode(sh.waitExit())
				_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: code})
				return code, false, false
			}
			if len(res.data) > 0 {
				if res.line {
					if seq, code, sentinel := parseSentinelLine(string(res.data), s.uuid); sentinel && seq == req.ID {
						// Drop the wrapper's framing newline (heldNewline) and flush
						// the command output as-is.
						heldNewline = false
						flush()
						_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: code})
						return code, true, false
					}
				}
				writeData(res.data)
				if out.Len() >= hostOutputBatchBytes {
					flush()
				}
			}
			if res.err != nil {
				flushHeld()
				flush()
				code := exitCode(sh.waitExit())
				_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: code})
				return code, false, false
			}
		case <-readDone:
			// The peer closed the shell channel while the command was still
			// running (agent Ctrl-C or disconnect). Kill the command tree now
			// rather than waiting for the shell to reach the sentinel; the
			// channel is gone, so there is nobody left to answer.
			killProcessTree(sh.cmd)
			// The tree is killed, but the parent's ends of the shell's pipes
			// are only closed by exec.Cmd.Wait; without it they leak until the
			// garbage collector finalises them.
			sh.reap()
			return -1, false, true
		case <-ticker.C:
			flush()
		}
	}
}

func (s *sshService) runFresh(req shellRequest, enc *jsonLineWriter, readDone <-chan struct{}) (exit int, aborted bool) {
	cmd := freshExecCmd(req.Cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
		return 127, false
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		// stdout's pipe was already created; without a process, nothing else
		// closes it.
		_ = stdout.Close()
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
		return 127, false
	}
	// The PowerShell wrapper switches the shared console output code page to
	// UTF-8; take the lease before the child exists so the original value can
	// be put back once it is gone. Every path below waits for the child before
	// returning, so the deferred release always runs after the process is
	// reaped.
	releaseCP := consoleCodePages.acquire()
	if err := startCommand(cmd); err != nil {
		// The reclamation scope is set up around the start, so a failure can
		// land after os/exec created these pipes and before any Wait would have
		// closed their parent ends.
		_ = stdout.Close()
		_ = stderr.Close()
		releaseCP()
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
		return 127, false
	}
	defer releaseCP()
	s.trackActive(cmd)
	defer s.clearActive(cmd)
	var wg sync.WaitGroup
	var killOnce sync.Once
	var abortedFlag atomic.Bool
	kill := func() { killOnce.Do(func() { killProcessTree(cmd) }) }
	copyLines := func(r *bufio.Reader, stderr bool) {
		defer wg.Done()
		lines := startLinePump(r)
		defer lines.close()
		ticker := time.NewTicker(hostOutputFlushInterval)
		defer ticker.Stop()
		var buf bytes.Buffer
		flush := func() { flushOutput(enc, req.ID, stderr, &buf) }
		for {
			select {
			case res, ok := <-lines.ch:
				if !ok {
					flush()
					return
				}
				if len(res.data) > 0 {
					buf.Write(res.data)
					if buf.Len() >= hostOutputBatchBytes {
						flush()
					}
				}
				if res.err != nil {
					flush()
					return
				}
			case <-readDone:
				// Peer closed the shell channel mid-command: kill the command
				// tree so its pipes close and both pumps exit.
				abortedFlag.Store(true)
				kill()
				return
			case <-ticker.C:
				flush()
			}
		}
	}
	wg.Add(2)
	go copyLines(bufio.NewReader(stdout), false)
	go copyLines(bufio.NewReader(stderr), true)
	// cmd.Wait closes the stdout/stderr pipes, so both readers must reach EOF
	// first; waiting before them silently truncates a large output while the
	// process still reports exit 0.
	wg.Wait()
	if abortedFlag.Load() {
		_ = cmd.Wait()
		return -1, true
	}
	err = cmd.Wait()
	exit = exitCode(err)
	_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: exit})
	return exit, false
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

// jsonLineWriter serializes JSON-line responses from the command loop, the
// stderr pump and one-shot exec streams.
type jsonLineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (j *jsonLineWriter) encode(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	_, err = j.w.Write(raw)
	return err
}
