package agent

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/proto"
)

// ErrInvalidRemoteLink reports a remote link that is not a QuickRelay link.
var ErrInvalidRemoteLink = errors.New(msg.AgentInvalidLink())

// ErrTokenRejected reports a link the relay refused (used, expired or forged).
var ErrTokenRejected = errors.New(msg.AgentLinkRejectedByRelay())

// ErrHostKeyMismatch reports that the SSH host key does not match the key the
// relay forwarded. The handshake is aborted before any command runs.
var ErrHostKeyMismatch = errors.New(msg.AgentHostKeyMismatch())

// ErrCommandTooLong reports a command longer than proto.MaxCommandBytes. It is
// refused locally so an over-long script reads as "command too long" instead of
// tearing the whole session down through an oversized audit frame. The error
// and the REPL response share the msg table wording.
var ErrCommandTooLong = errors.New(msg.AgentCommandTooLong())

// ErrInterrupted reports that a command was aborted by SIGINT/Ctrl-C. The REPL
// reports it as a refusal for that one command and stays open.
var ErrInterrupted = errors.New(msg.AgentInterrupted())

// ErrTerminated reports a session stopped by SIGTERM. It is a normal end: main
// maps it to exit 0 after the best-effort bye.
var ErrTerminated = errors.New(msg.AgentTerminated())

// maxShellResponseBytes bounds one host response line on the agent side. A
// correct host batches output at 32 KiB, so even worst-case JSON escaping of a
// response stays far below this; a host that sends one longer line is not
// speaking the protocol and the agent refuses to buffer it without bound.
const maxShellResponseBytes = 1 << 20

// errShellResponseTooLong reports a host response line over
// maxShellResponseBytes.
var errShellResponseTooLong = errors.New(msg.AgentShellResponseTooLong())

// readLineBounded reads one '\n'-terminated line from r, keeping at most max
// bytes: an over-long line is drained to its newline (so the stream stays in
// sync) and reported as errShellResponseTooLong instead of being buffered
// whole. A partial line on read failure is returned with the error, the way
// ReadBytes does.
func readLineBounded(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		line = append(line, frag...)
		if len(line) > max {
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
			return nil, errShellResponseTooLong
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

// TokenError reports a remote link the relay refused, carrying the relay's
// wire reason (token-used, token-expired, token-invalid, ...). It matches
// ErrTokenRejected so existing error handling keeps working.
type TokenError struct{ Reason string }

func (e *TokenError) Error() string { return msg.AgentLinkRejectedReason(e.Reason) }

// Is matches ErrTokenRejected so errors.Is(err, ErrTokenRejected) still holds.
func (e *TokenError) Is(target error) bool { return target == ErrTokenRejected }

// SessionClosedError reports that the relay ended the session and carries the
// relay's close reason. Error renders a Chinese next-step hint for the reasons
// an operator can act on and falls back to the raw reason otherwise.
type SessionClosedError struct{ Reason string }

func (e *SessionClosedError) Error() string {
	if text, ok := msg.AgentCloseNotice(e.Reason); ok {
		return text
	}
	return msg.AgentSessionClosed(e.Reason)
}

// TokenRejectedNotice renders a Chinese next-step hint for a refused link. An
// unrecognized reason keeps the wire reason inside the Chinese sentence.
func TokenRejectedNotice(reason string) string {
	return msg.AgentTokenRejected(reason)
}

// closeGrace bounds how long Close waits for the teardown it started. The
// value matches the SIGTERM watchdog in cmd/agent (signalGrace): long enough
// for a healthy transport to finish every channel close, short enough that a
// wedged one cannot keep the agent process alive. It is a variable so tests
// can shorten the wait.
var closeGrace = 3 * time.Second

// Session is one connected operator session: an SSH client over the relay
// bridge plus the persistent shell channel it drives.
type Session struct {
	fc      proto.FrameConn
	streams *proto.Dispatch
	stream  net.Conn
	client  *ssh.Client

	// Fresh makes every exec use a one-shot process instead of the
	// persistent shell.
	Fresh bool

	mu       sync.Mutex
	seq      uint64
	usedIDs  usedIDWindow
	sessErr  error
	stop     sync.Once
	ended    chan struct{}
	endOnce  sync.Once
	runEnded chan struct{}
	runOnce  sync.Once

	// shellMu guards the current shell channel. Closing it is how an interrupt
	// unblocks an in-flight command, and the next exec re-opens it. The open
	// itself runs outside this lock (see beginExec): it waits for the peer,
	// and Close takes the lock from the exit path.
	shellMu sync.Mutex
	// shellOpenMu serialises shell opens without holding shellMu, so two
	// callers cannot open two shells at once.
	shellOpenMu sync.Mutex
	shell       shellCloser
	in          io.WriteCloser
	reader      *bufio.Reader
	executing   bool
	// opening is true from the moment a shell open starts until the shell is
	// installed (or dropped). An interrupt that lands in that window is
	// recorded in interrupted: the opener either drops the shell it gets or
	// finds the command already interrupted. The window has to cover the
	// installation too - a state where the session looks idle (no opening,
	// no executing command) while an open is in flight would swallow the
	// interrupt and let the command run as if it had never been pressed.
	opening     bool
	interrupted bool
	// openShellFn opens a fresh shell channel. It is nil in production, where
	// openShell does the work; tests set it to drive the moment between "the
	// open finished" and "the shell is installed".
	openShellFn func() (shellCloser, io.WriteCloser, *bufio.Reader, error)

	// openSFTPFn starts the SFTP subsystem. It is nil in production, where
	// openSFTP does the work; tests set it to drive the window between "the
	// transfer is marked in flight" and "the subsystem was opened" - the same
	// window openShellFn exists for on the command side, and the place where a
	// SIGTERM lands on a request that failed without ever reaching the peer.
	openSFTPFn func() (*sftp.Client, *ssh.Session, error)

	// sftpMu guards the SFTP subsystem used by push/pull. Closing the
	// subsystem's SSH session is how an interrupt unblocks an in-flight
	// transfer, and the next transfer re-opens it.
	sftpMu              sync.Mutex
	sftp                *sftp.Client
	sftpSess            *ssh.Session
	transferring        bool
	transferInterrupted bool

	terminated atomic.Bool
	closing    atomic.Bool

	// terminateCaughtTransfer records that Terminate began while a transfer was
	// in flight, so transfer() can tell a request the teardown killed from one
	// that failed on its own terms before the signal arrived. It only ever means
	// the transfer that was in flight when the signal started; a request issued
	// later is not something the signal caught. Terminate sets it under sftpMu,
	// in the same section that raises terminated: beginTransfer raises
	// transferring in that same lock, so a transfer is either already running
	// when the signal starts (caught, pinned by
	// TestTerminateDuringSubsystemOpenMapsEvenNonDebris) or starts after the flag
	// is visible to it. The second needs no record when no subsystem is cached -
	// beginTransfer refuses the request itself (pinned by
	// TestTerminateBeforeTransferStartsNonDebrisReportsTerminated) - but a cached
	// subsystem is returned before that check, so a late transfer still finds
	// this record set and can have its own failure swallowed by it. That window
	// is the residual named in CHANGELOG.md and pinned by
	// TestStaleCaughtTransferRecordSwallowsLateCachedTransfer, not a case this
	// slice closes. Nothing ever clears it - once the session is terminating it
	// stays terminating.
	terminateCaughtTransfer atomic.Bool
}

// shellCloser is the part of *ssh.Session the session needs from the shell
// channel: closing it is how an interrupt unblocks an in-flight command. The
// interface lets tests substitute a closer that blocks.
type shellCloser interface {
	Close() error
}

type readyPayload struct {
	SessionID  string `json:"session_id"`
	HostPubkey string `json:"host_pubkey"`
	Deadline   string `json:"deadline"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// shellResponse mirrors the host's JSON-line reply shape.
type shellResponse struct {
	ID     uint64 `json:"id"`
	Done   bool   `json:"done"`
	Stdout string `json:"stdout_tail,omitempty"`
	Stderr string `json:"stderr_tail,omitempty"`
	Exit   int    `json:"exit"`
	Error  string `json:"error,omitempty"`
}

// commandError is a host-declared failure that was already streamed to the
// caller as a JSON line; transport failures are distinct so the REPL can emit
// its own {id,error} response for them.
type commandError struct{ msg string }

func (e *commandError) Error() string { return e.msg }

// shellRequest is the JSON line sent to the host shell channel.
type shellRequest struct {
	ID    uint64 `json:"id"`
	Cmd   string `json:"cmd"`
	Fresh bool   `json:"fresh,omitempty"`
}

// ParseRemoteLink extracts the token from the display link fragment and
// derives the relay's /ws/agent endpoint. Nothing is fetched from the URL.
//
// It is the counterpart of the console's LinkFor: the console builds the link
// an operator copies, this turns it back into an endpoint plus a token. The
// token must be the whole fragment, so a base URL that already carried a
// fragment has to have it replaced rather than extended (see the chain test in
// cmd/server).
func ParseRemoteLink(raw string) (endpoint, token string, err error) {
	// Errors never echo the input: a malformed link may still carry the
	// one-time token in its path or fragment.
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", ErrInvalidRemoteLink
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", "", ErrInvalidRemoteLink
	}
	if strings.HasPrefix(u.Fragment, "token=") {
		frag := strings.TrimPrefix(u.Fragment, "token=")
		if frag != "" && !strings.Contains(frag, "&") {
			token = frag
		}
	}
	if token == "" || strings.Contains(token, "/") {
		return "", "", ErrInvalidRemoteLink
	}
	u.Fragment = ""
	u.RawQuery = ""
	u.Path = strings.TrimRight(u.Path, "/") + "/ws/agent"
	return u.String(), token, nil
}

// sshHandshakeTimeout bounds the SSH handshake over the relayed byte stream.
// ClientConfig.Timeout only covers the TCP dial ssh.Dial performs before the
// handshake; ssh.NewClientConn ignores it, so a peer that never sends its
// banner would otherwise block Connect forever.
const sshHandshakeTimeout = 10 * time.Second

// sshHandshake runs the SSH handshake over stream under its own deadline:
// the earlier of timeout and the ctx deadline, with ctx cancellation expiring
// the stream deadline to wake a blocked read or write. After a successful
// handshake the stream deadline is cleared so the SSH session keeps an
// unbounded stream.
func sshHandshake(ctx context.Context, stream net.Conn, cfg *ssh.ClientConfig, addr string, timeout time.Duration) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := stream.SetDeadline(deadline); err != nil {
		return nil, nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
	})
	conn, chans, reqs, err := ssh.NewClientConn(stream, addr, cfg)
	if !stop() {
		// The cancellation callback already ran (or is about to): it may
		// expire the stream deadline at any moment, so the conn cannot be
		// handed to a session even when the handshake just succeeded.
		if err == nil {
			_ = conn.Close()
		}
		return nil, nil, nil, ctx.Err()
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, nil, ctxErr
		}
		return nil, nil, nil, err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	return conn, chans, reqs, nil
}

// Connect redeems the remote link token with the first authentication frame
// and starts the SSH client handshake over the relayed byte stream. The host
// key is pinned to the key the relay forwarded.
func Connect(ctx context.Context, remoteURL string) (*Session, error) {
	endpoint, token, err := ParseRemoteLink(remoteURL)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, 10*time.Second)
	ws, _, err := websocket.Dial(dialCtx, endpoint, nil)
	cancelDial()
	if err != nil {
		return nil, msg.AgentDialRelay(err)
	}
	fc := proto.NewFrameConn(ws)
	dispatch := proto.NewDispatch(fc)
	owned := false
	defer func() {
		if !owned {
			_ = dispatch.Close()
		}
	}()

	signer, authKey, err := newEphemeralKey()
	if err != nil {
		return nil, err
	}

	hsCtx, cancelHS := context.WithTimeout(ctx, 10*time.Second)
	defer cancelHS()
	hello, _ := json.Marshal(struct {
		Token        string   `json:"token"`
		Pubkey       string   `json:"pubkey"`
		Capabilities []string `json:"capabilities,omitempty"`
	}{Token: token, Pubkey: authKey, Capabilities: []string{proto.CapabilityPong}})
	if err := dispatch.SendControl(hsCtx, proto.Frame{Type: proto.FrameAgentHello, JSON: hello}); err != nil {
		return nil, msg.AgentSendHello(err)
	}
	f, err := dispatch.ReadControl(hsCtx)
	if err != nil {
		return nil, msg.AgentReadReady(err)
	}
	if f.Type == proto.FrameClose {
		var cp closePayload
		_ = json.Unmarshal(f.JSON, &cp)
		return nil, &TokenError{Reason: cp.Reason}
	}
	if f.Type != proto.FrameReady {
		return nil, msg.AgentUnexpectedFrame(string(f.Type), string(proto.FrameReady))
	}
	var ready readyPayload
	if err := json.Unmarshal(f.JSON, &ready); err != nil || ready.HostPubkey == "" {
		return nil, msg.AgentReadyMissingHostKey(err)
	}
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ready.HostPubkey))
	if err != nil {
		return nil, msg.AgentParseHostKey(err)
	}

	stream := dispatch.Stream()
	sshCfg := &ssh.ClientConfig{
		User: "quickrelay-agent",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if !equalPublicKeys(key, pinned) {
				return ErrHostKeyMismatch
			}
			return nil
		},
	}
	sshConn, chans, reqs, err := sshHandshake(ctx, stream, sshCfg, "quickrelay", sshHandshakeTimeout)
	if err != nil {
		if errors.Is(err, ErrHostKeyMismatch) {
			return nil, err
		}
		return nil, msg.AgentSSHHandshake(err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)

	sftpClient, sftpSess, err := openSFTP(client)
	if err != nil {
		client.Close()
		return nil, err
	}
	closeSFTP := func() {
		sftpSess.Close()
		sftpClient.Close()
	}

	shell, err := client.NewSession()
	if err != nil {
		closeSFTP()
		client.Close()
		return nil, msg.AgentOpenShell(err)
	}
	stdin, err := shell.StdinPipe()
	if err != nil {
		shell.Close()
		closeSFTP()
		client.Close()
		return nil, msg.AgentShellStdin(err)
	}
	stdoutPipe, err := shell.StdoutPipe()
	if err != nil {
		shell.Close()
		closeSFTP()
		client.Close()
		return nil, msg.AgentShellStdout(err)
	}
	if err := shell.Shell(); err != nil {
		shell.Close()
		closeSFTP()
		client.Close()
		return nil, msg.AgentRequestShell(err)
	}

	owned = true
	s := &Session{
		fc:       fc,
		streams:  dispatch,
		stream:   stream,
		client:   client,
		sftp:     sftpClient,
		sftpSess: sftpSess,
		shell:    shell,
		in:       stdin,
		reader:   bufio.NewReader(stdoutPipe),
		ended:    make(chan struct{}),
	}
	// The control consumer drains heartbeat pings (P2-9) and turns a relay
	// FrameClose into a session end (P2-8), even while the REPL is blocked on
	// stdin.
	go s.consumeControl()
	return s, nil
}

// consumeControl is the only reader of the Dispatch control queue once the
// session is up. It drains pings so a long session cannot overflow the bounded
// queue, and records the relay's reason and ends the REPL when the relay
// closes the session.
func (s *Session) consumeControl() {
	for {
		f, err := s.streams.ReadControl(context.Background())
		if err != nil {
			s.onControlClosed()
			return
		}
		if s.recordControlClose(f) {
			return
		}
		// Any other control frame (including FramePing) is drained: Dispatch
		// answers pings with FramePong in its read loop, so the session loop
		// only has to keep the bounded queue from overflowing on a long
		// session.
	}
}

// onControlClosed records the end of the control queue. An intentional Close
// must not be reported as a session failure, so that path only wakes Run. A
// relay-initiated end records a reason and interrupts any in-flight command.
func (s *Session) onControlClosed() {
	if !s.closing.Load() {
		if derr := s.streams.Err(); derr != nil && !errors.Is(derr, io.EOF) {
			s.setSessionErr(derr)
		} else {
			s.setSessionErr(&SessionClosedError{Reason: "relay-closed"})
		}
		s.interruptCurrent()
	}
	s.endSession()
}

// FrameClose queues through deliverControl before finish() closes the queue; a
// consumer blocked in ReadControl gets the frame first and unblocks the read
// loop, so the control consumer and the stream reader see the close in either
// order (closing the control channel without draining can also surface io.EOF
// before the frame). The close path is the only place the reason is recorded.
func (s *Session) recordControlClose(f proto.Frame) bool {
	if f.Type != proto.FrameClose {
		return false
	}
	var cp closePayload
	_ = json.Unmarshal(f.JSON, &cp)
	if cp.Reason == "" {
		cp.Reason = "relay-closed"
	}
	s.setSessionErr(&SessionClosedError{Reason: cp.Reason})
	s.interruptCurrent()
	s.endSession()
	return true
}

// endSession closes the ended channel once, waking Run.
func (s *Session) endSession() {
	s.endOnce.Do(func() { close(s.ended) })
}

func equalPublicKeys(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
}

func newEphemeralKey() (ssh.Signer, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", msg.AgentGenerateKey(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", msg.AgentKeySigner(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", msg.AgentPublicKey(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), nil
}

// Exec sends one command request and streams the host's JSON-line responses
// to out until the command reports done. It returns the exit code.
func (s *Session) Exec(command string, fresh bool, out io.Writer) (int, error) {
	s.mu.Lock()
	s.seq++
	id := s.seq
	s.mu.Unlock()
	return s.execWithID(id, command, fresh, out)
}

// execWithID is Exec with a caller-assigned request id, used by the REPL so
// the echoed id matches the request the operator sent.
func (s *Session) execWithID(id uint64, command string, fresh bool, out io.Writer) (int, error) {
	if len(command) > proto.MaxCommandBytes {
		return -1, ErrCommandTooLong
	}
	in, reader, err := s.beginExec()
	if err != nil {
		return -1, err
	}
	defer s.endExec()

	req := shellRequest{ID: id, Cmd: command, Fresh: fresh}
	raw, err := json.Marshal(req)
	if err != nil {
		return -1, err
	}
	if _, err := in.Write(append(raw, '\n')); err != nil {
		return -1, msg.AgentWriteCommand(err)
	}
	for {
		line, err := readLineBounded(reader, maxShellResponseBytes)
		if len(line) > 0 {
			if _, werr := out.Write(line); werr != nil {
				return -1, werr
			}
			var resp shellResponse
			if json.Unmarshal(line, &resp) == nil {
				if resp.Error != "" {
					return -1, &commandError{msg: resp.Error}
				}
				if resp.Done {
					return resp.Exit, nil
				}
			}
		}
		if err != nil {
			// A session that ended under the read outranks an interrupt: report
			// the relay reason instead of "interrupted", and treat SIGTERM's
			// interrupt as a termination rather than an interrupted command.
			if s.terminated.Load() {
				return -1, ErrTerminated
			}
			if sessErr := s.takeSessionErr(); sessErr != nil {
				return -1, sessErr
			}
			if s.takeInterrupted() {
				return -1, ErrInterrupted
			}
			if errors.Is(err, errShellResponseTooLong) {
				return -1, err
			}
			return -1, msg.AgentReadCommandOutput(err)
		}
	}
}

// beginExec marks a command in flight and returns the current shell's stdin
// and a fresh reader over its stdout. If the previous interrupt left no shell,
// it opens a new channel so the session continues with the next command.
//
// The open runs with shellMu released. It waits for the peer to answer the
// session and shell requests, and Close - the exit path of the REPL and of the
// SIGTERM watchdog - takes the same lock: holding it across that wait would
// let a peer that stopped answering block the whole teardown. shellOpenMu
// serialises the opens instead, so two callers still cannot open two shells.
//
// An interrupt that lands while the shell is opening is recorded, and the
// opened shell is dropped instead of being handed to a command nobody is
// waiting for. The same shape the SFTP subsystem already uses.
func (s *Session) beginExec() (io.WriteCloser, *bufio.Reader, error) {
	s.shellOpenMu.Lock()
	defer s.shellOpenMu.Unlock()
	s.shellMu.Lock()
	if s.shell != nil {
		s.executing = true
		s.interrupted = false
		in, reader := s.in, s.reader
		s.shellMu.Unlock()
		return in, reader, nil
	}
	if s.terminated.Load() || s.closing.Load() {
		s.shellMu.Unlock()
		return nil, nil, ErrTerminated
	}
	s.opening = true
	s.interrupted = false
	s.shellMu.Unlock()

	open := s.openShellFn
	if open == nil {
		open = s.openShell
	}
	shell, stdin, reader, err := open()

	// Reading the interrupt flag and installing the shell happen in one
	// critical section: an interrupt that lands between the open finishing
	// and the installation would otherwise find the session idle - the
	// opening state is gone and no command is running yet - and be dropped.
	// The command would then run as if the interrupt had never been pressed.
	s.shellMu.Lock()
	interrupted := s.interrupted
	s.interrupted = false
	closing := s.closing.Load() || s.terminated.Load()
	s.opening = false
	switch {
	case err != nil:
		s.shellMu.Unlock()
		return nil, nil, err
	case interrupted:
		// An interrupt landed while the shell was opening: drop it and
		// report the interrupt instead of running the command.
		s.shellMu.Unlock()
		go func() { _ = shell.Close() }()
		return nil, nil, ErrInterrupted
	case closing:
		s.shellMu.Unlock()
		go func() { _ = shell.Close() }()
		return nil, nil, ErrTerminated
	}
	s.shell, s.in, s.reader = shell, stdin, reader
	s.executing = true
	s.shellMu.Unlock()
	return stdin, reader, nil
}

// endExec clears the in-flight flag.
func (s *Session) endExec() {
	s.shellMu.Lock()
	s.executing = false
	s.shellMu.Unlock()
}

// openShell opens a fresh shell channel. It waits for the peer, so the
// caller must not hold shellMu across it.
func (s *Session) openShell() (shellCloser, io.WriteCloser, *bufio.Reader, error) {
	shell, err := s.client.NewSession()
	if err != nil {
		return nil, nil, nil, msg.AgentOpenShell(err)
	}
	stdin, err := shell.StdinPipe()
	if err != nil {
		shell.Close()
		return nil, nil, nil, msg.AgentShellStdin(err)
	}
	stdoutPipe, err := shell.StdoutPipe()
	if err != nil {
		shell.Close()
		return nil, nil, nil, msg.AgentShellStdout(err)
	}
	if err := shell.Shell(); err != nil {
		shell.Close()
		return nil, nil, nil, msg.AgentRequestShell(err)
	}
	return shell, stdin, bufio.NewReader(stdoutPipe), nil
}

// openSFTP starts one SFTP subsystem on the SSH connection and returns its
// client together with the session that carries it. The session is kept because
// closing it is what unblocks an in-flight request: pkg/sftp's Client.Close only
// closes the subsystem's stdin and then waits for the server, and a host wedged
// inside a file operation never answers.
func openSFTP(client *ssh.Client) (*sftp.Client, *ssh.Session, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, nil, msg.AgentStartSFTP(err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		return nil, nil, msg.AgentSFTPStdin(err)
	}
	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		return nil, nil, msg.AgentSFTPStdout(err)
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		sess.Close()
		return nil, nil, msg.AgentStartSFTP(err)
	}
	cl, err := sftp.NewClientPipe(stdoutPipe, stdin)
	if err != nil {
		sess.Close()
		return nil, nil, msg.AgentStartSFTP(err)
	}
	return cl, sess, nil
}

// Interrupt aborts the in-flight command or transfer, if any, and keeps the
// session open. Ctrl-C in a terminal lands here. With nothing running it does
// nothing, so an idle session keeps its shell (and its current directory).
func (s *Session) Interrupt() { s.interruptCurrent() }

// interruptCurrent closes the current shell channel so a blocked read in
// execWithID returns, and closes the SFTP subsystem the same way when a
// transfer is in flight. The host kills the closed channel's process tree, so
// the running command stops.
func (s *Session) interruptCurrent() {
	s.interruptExec()
	s.interruptTransfer()
}

// interruptExec closes the current shell channel so a blocked read in
// execWithID returns; the next command re-opens the channel. The close runs in
// its own goroutine: the channel close can block behind a wedged transport,
// and an interrupt must never wait for the thing it is trying to stop.
//
// An interrupt that lands while the shell is still opening finds no channel
// to close: the flag is recorded instead, and beginExec drops the shell it
// opens.
func (s *Session) interruptExec() {
	s.shellMu.Lock()
	if !s.executing && !s.opening {
		s.shellMu.Unlock()
		return
	}
	s.interrupted = true
	shell := s.shell
	s.shell, s.in, s.reader = nil, nil, nil
	s.shellMu.Unlock()
	if shell != nil {
		go func() { _ = shell.Close() }()
	}
}

// interruptTransfer marks the in-flight transfer interrupted and drops its
// subsystem. Both closes run in their own goroutine: the channel close can block
// behind a wedged transport, and an interrupt must never wait for the thing it
// is trying to stop.
func (s *Session) interruptTransfer() {
	s.sftpMu.Lock()
	if !s.transferring {
		s.sftpMu.Unlock()
		return
	}
	s.transferInterrupted = true
	cl, sess := s.sftp, s.sftpSess
	s.sftp, s.sftpSess = nil, nil
	s.sftpMu.Unlock()
	if cl == nil && sess == nil {
		// The subsystem was still opening; beginTransfer drops it.
		return
	}
	go func() {
		if sess != nil {
			_ = sess.Close()
		}
		if cl != nil {
			_ = cl.Close()
		}
	}()
}

// takeInterrupted consumes the interrupt flag left by Interrupt.
func (s *Session) takeInterrupted() bool {
	s.shellMu.Lock()
	defer s.shellMu.Unlock()
	was := s.interrupted
	s.interrupted = false
	return was
}

// beginTransfer marks a push/pull in flight and returns the SFTP subsystem to
// use, re-opening it after an earlier interrupt closed it.
func (s *Session) beginTransfer() (*sftp.Client, error) {
	s.sftpMu.Lock()
	s.transferring = true
	s.transferInterrupted = false
	cl := s.sftp
	if cl != nil {
		s.sftpMu.Unlock()
		return cl, nil
	}
	if s.terminated.Load() || s.closing.Load() {
		s.sftpMu.Unlock()
		return nil, ErrTerminated
	}
	s.sftpMu.Unlock()

	open := s.openSFTPFn
	if open == nil {
		open = func() (*sftp.Client, *ssh.Session, error) { return openSFTP(s.client) }
	}
	opened, sess, err := open()
	if err != nil {
		return nil, err
	}
	s.sftpMu.Lock()
	if s.transferInterrupted {
		// An interrupt landed while the subsystem was opening: drop it and
		// report the interrupt instead of starting the transfer.
		s.sftpMu.Unlock()
		go func() {
			_ = sess.Close()
			_ = opened.Close()
		}()
		return nil, ErrInterrupted
	}
	s.sftp, s.sftpSess = opened, sess
	s.sftpMu.Unlock()
	return opened, nil
}

// endTransfer clears the in-flight flag and reports whether an interrupt landed
// while the transfer was running.
func (s *Session) endTransfer() bool {
	s.sftpMu.Lock()
	defer s.sftpMu.Unlock()
	s.transferring = false
	was := s.transferInterrupted
	s.transferInterrupted = false
	return was
}

// transferTeardownDebris reports an error that is the wreckage of a subsystem
// being torn down rather than an answer anybody gave.
//
// The handle is structural, not the wording: when the subsystem's channel dies,
// pkg/sftp broadcasts its own connection-lost value to every request still in
// flight (connectionLostError, module conn.go:218-223, which either returns
// ErrSSHFxConnectionLost or wraps the read error inside it), and that is exactly
// what the CI history printed - "打开远端文件 … 失败：connection lost: EOF" in run
// 51813836058's check job 160184773119 (that job's run_attempt 1; the run has since
// been re-run and now reports run_attempt 2 with conclusion success). A bare io.EOF is deliberately not the
// test: end of file is a normal protocol event that the module itself
// distinguishes from a lost channel, and it also shows up in errors that are not
// teardown at all (the subsystem re-open on a dead transport reports it).
func transferTeardownDebris(err error) bool {
	return errors.Is(err, sftp.ErrSSHFxConnectionLost)
}

// transferOwnFailure reports a failure the request produced on its own terms: a
// decision the agent made, a condition of the local filesystem, or a verdict the
// host actually answered with - as opposed to wreckage left by tearing this
// session down. Such an error is the operator's only report of what went wrong
// and must survive a termination that arrives around it.
//
// The three tests are structural, in decreasing order of how much they cover:
//
//   - TransferVerdict, tagged by the production side (see the type's comment in
//     transfer.go) at every site whose failure cannot come from the transport:
//     the directory refusal, the refused-overwrite sentinel, and the local
//     open/stat/mkdir/create/close wrappers.
//   - *sftp.StatusError, which on this code path only arrives from a status
//     packet: an answer proves the channel was still up, so the failure is
//     the peer's verdict. The value is not proof in general - the library also
//     synthesises two StatusError values locally: Client.lockOpenSlot (module
//     client.go:816-829) returns one when ForceSingleFile is enabled, and
//     File.Sync (client.go:2340-2369) returns one when the fsync extension is
//     missing. Neither is reachable on this path - the option name appears in
//     this repository only in the sentences that say it is unused (CHANGELOG.md
//     included), and the transfer helpers never call Sync. pkg/sftp normalises FxEOF, FxNoSuchFile and
//     FxPermissionDenied into io.EOF, fs.ErrNotExist and fs.ErrPermission before
//     returning (normaliseError in the module's client.go), and leaves every other
//     code - FxFailure among them - as a StatusError, which is why the third test
//     below is still needed.
//   - The four sentinel errors, covering the normalised answers and the local
//     syscalls that already match them.
//
// What this deliberately does not claim: an untagged error that is neither a
// status packet nor one of those four sentinels is not recognised as a verdict.
// Those are the shapes that reach transfer() from the transport itself, and the
// mapping there prefers silence on a torn-down session over guessing. It also
// does not cover the copy stage: io.Copy in PushWithOptions and PullWithOptions
// can fail on the local half (a read error on the source file, a write error such
// as ENOSPC on the destination) and those two sites are not tagged, because the
// same call can fail on the remote half too and no structure tells the two apart
// after the fact. A local condition raised while copying, caught by a
// termination, is therefore reported as the termination - registered as a
// residual in CHANGELOG.md rather than claimed as covered.
func transferOwnFailure(err error) bool {
	var verdict *TransferVerdict
	if errors.As(err, &verdict) {
		return true
	}
	var status *sftp.StatusError
	if errors.As(err, &status) {
		return true
	}
	return errors.Is(err, ErrTargetExists) ||
		errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, fs.ErrExist) ||
		errors.Is(err, fs.ErrPermission)
}

// transfer runs one push or pull with the interrupt plumbing: an interrupt
// during the transfer aborts it, and SIGTERM reports the termination instead of
// the channel wreckage the teardown leaves behind.
//
// SIGTERM outranks a teardown error but never the request's own verdict. The
// teardown triggered by Terminate's own bye can fail the in-flight request
// before interruptTransfer marks anything (run 51813836058 went red on exactly
// that), so the interrupt flag cannot be what carries the mapping - but the flag
// alone is also too broad, because a request that failed on its own can have its
// error reach transfer() while the same termination is still on its way to
// interruptTransfer, and swallowing that leaves the operator with a silent end on
// a real error. Two signals say the failure came from this session being torn
// down: the error carries the module's connection-lost structure, or the signal
// began while this transfer was the in-flight one. An error that is instead
// recognisably the peer's or the filesystem's own answer is reported as it came.
//
// A transfer that begins after the signal has already landed needs no third
// signal, and the shapes were measured rather than reasoned out: with no
// subsystem cached, beginTransfer refuses the request itself (its own check,
// pinned by TestTerminateBeforeTransferStartsNonDebrisReportsTerminated), and
// with a cached subsystem on a transport that is gone the request fails with the
// connection-lost value above (pinned by TestTransportDeathMidTransferStillReports
// for the untorn case and TestLateTerminateKeepsOwnTransferFailure for the torn
// one). A snapshot of the flag taken at entry would therefore decide nothing the
// two signals do not, so it is not there.
//
// The remaining ambiguity is documented rather than hidden: a request still in
// flight when Terminate begins, failing with something neither signal can
// classify, is reported as the termination. There is no state left to consult at
// that point - the session is ending, and SIGTERM is declared to end it without
// an extra error line.
func (s *Session) transfer(op func(*sftp.Client) error) error {
	p, err := s.beginTransfer()
	if err == nil {
		err = op(p)
	}
	interrupted := s.endTransfer()
	if err != nil {
		if s.terminated.Load() && !transferOwnFailure(err) &&
			(transferTeardownDebris(err) || s.terminateCaughtTransfer.Load()) {
			return ErrTerminated
		}
		if interrupted {
			return ErrInterrupted
		}
	}
	return err
}

// Push uploads one file to the host.
func (s *Session) Push(local, remote string, force bool) error {
	return s.transfer(func(p *sftp.Client) error {
		return PushWithOptions(p, local, remote, TransferOptions{Force: force})
	})
}

// Pull downloads one file from the host.
func (s *Session) Pull(remote, local string, force bool) error {
	return s.transfer(func(p *sftp.Client) error {
		return PullWithOptions(p, remote, local, TransferOptions{Force: force})
	})
}

func (s *Session) setSessionErr(err error) {
	s.mu.Lock()
	if s.sessErr == nil {
		s.sessErr = err
	}
	s.mu.Unlock()
}

func (s *Session) takeSessionErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessErr
}

// sendBye tells the relay the operator exited the REPL normally, so the
// session close reason is agent-quit rather than agent-lost. It is best
// effort: a dead transport must not block the exit path.
func (s *Session) sendBye() {
	if s.streams == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.streams.SendControlSync(ctx, proto.Frame{Type: proto.FrameBye})
}

// Terminate ends the session on SIGTERM: it sends a best-effort bye (so the
// relay records agent-quit rather than agent-lost), interrupts any in-flight
// command or transfer and wakes Run, which returns ErrTerminated for a normal
// exit. It is bounded so a dead transport cannot wedge the exit path.
func (s *Session) Terminate() {
	// Record what the signal caught before it is visible to anyone else, under
	// the lock that guards the in-flight mark. Doing the two steps in one
	// critical section is what closes the gap where a transfer starts between
	// raising the flag and the interrupt running: it either finds the flag set at
	// its own start, or it is already marked as transferring here. sftpMu is never
	// held across a network write (beginTransfer opens outside it, Close detaches
	// with a bounded wait), so this cannot stall the exit path behind the peer.
	s.sftpMu.Lock()
	if s.transferring {
		s.terminateCaughtTransfer.Store(true)
	}
	s.terminated.Store(true)
	s.sftpMu.Unlock()

	s.sendBye()
	s.interruptCurrent()
	s.endSession()
}

// Done is closed once the session has ended, whether the REPL loop has returned
// or not. Terminate closes it itself, so it cannot be used to tell whether the
// loop stopped: main waits on RunDone for that.
func (s *Session) Done() <-chan struct{} { return s.ended }

// RunDone is closed once the REPL loop (Run) has returned. It bounds the SIGTERM
// force-exit: a loop wedged inside an operation the transport cannot unblock
// must still take the process down.
func (s *Session) RunDone() <-chan struct{} { return s.runDoneChan() }

// runDoneChan creates the loop-returned channel on first use, so a hand-built
// Session cannot panic in markRunEnded.
func (s *Session) runDoneChan() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runEnded == nil {
		s.runEnded = make(chan struct{})
	}
	return s.runEnded
}

// markRunEnded records that Run returned. It is safe to call more than once and
// on a session that never ran.
func (s *Session) markRunEnded() {
	s.runOnce.Do(func() { close(s.runDoneChan()) })
}

// detachLockTimeout bounds how long Close waits for shellMu / sftpMu to hand
// over the current handles. Something is expected to hold those locks only
// briefly now that the opens run outside them, but Close is on the exit path:
// it gives up on the lock rather than wait, and closing the SSH client tears
// the channels down anyway. It is a variable so tests can shorten the wait.
var detachLockTimeout = 100 * time.Millisecond

// tryLockWithin takes mu, giving up after detachLockTimeout. It reports
// whether the lock was taken; the caller must unlock mu when it returns true.
func tryLockWithin(mu *sync.Mutex) bool {
	deadline := time.Now().Add(detachLockTimeout)
	for {
		if mu.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// Close tears down the SSH client, sftp client and relay connection.
//
// The teardown runs in the background and Close waits for it up to
// closeGrace. Closing a channel whose transport is wedged blocks forever (the
// same reason the interrupt path closes the shell in its own goroutine, see
// interruptExec), and Close sits on the exit path of the REPL and of the
// SIGTERM watchdog: it must not become the thing that keeps the agent alive.
// Every handle closes on its own goroutine, so one wedged close neither holds
// up the others nor keeps the relay connection open, and the teardown keeps
// running past the wait, so the resources are released eventually.
//
// Take the handle locks with a bound as well: a caller stuck holding one of
// them must not stall the teardown. When a lock is not available in time the
// handle is left in place - the SSH client close below tears every channel
// down anyway - and Close still returns within its grace.
func (s *Session) Close() {
	s.stop.Do(func() {
		s.closing.Store(true)
		var shell shellCloser
		if tryLockWithin(&s.shellMu) {
			shell = s.shell
			s.shell, s.in, s.reader = nil, nil, nil
			s.shellMu.Unlock()
		}
		var cl *sftp.Client
		var sess *ssh.Session
		if tryLockWithin(&s.sftpMu) {
			cl, sess = s.sftp, s.sftpSess
			s.sftp, s.sftpSess = nil, nil
			s.sftpMu.Unlock()
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			var wg sync.WaitGroup
			closeOne := func(f func()) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					f()
				}()
			}
			if shell != nil {
				closeOne(func() { _ = shell.Close() })
			}
			if sess != nil {
				closeOne(func() { _ = sess.Close() })
			}
			if cl != nil {
				closeOne(func() { _ = cl.Close() })
			}
			if s.client != nil {
				closeOne(func() { _ = s.client.Close() })
			}
			if s.streams != nil {
				closeOne(func() { _ = s.streams.Close() })
			}
			if s.fc != nil {
				closeOne(func() { _ = s.fc.Close("agent-exit") })
			}
			wg.Wait()
		}()
		select {
		case <-done:
		case <-time.After(closeGrace):
		}
		s.endSession()
	})
}
