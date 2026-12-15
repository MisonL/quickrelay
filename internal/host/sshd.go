package host

import (
	"bufio"
	"context"
	"crypto/rand"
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
)

// Options configure the embedded SSH server.
type Options struct {
	// SessionTTL is a fallback when the relay does not provide a deadline.
	SessionTTL time.Duration
	// SFTP handles the sftp subsystem when set.
	SFTP func(ch ssh.Channel) error
	// AuditTimeout bounds the wait for a relay ack before pausing commands.
	AuditTimeout time.Duration
	// Logger receives diagnostic output; defaults to io.Discard.
	Logger *log.Logger
}

// persistentShell is one long-lived shell process shared by all commands of
// a session, so cwd and environment survive between exec calls.
type persistentShell struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bufio.Reader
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
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	Exit   int    `json:"exit"`
	Error  string `json:"error,omitempty"`
}

type sshService struct {
	ctx   context.Context
	uuid  string
	opts  Options
	log   *log.Logger
	audit *auditGate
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
		return fmt.Errorf("host: parse agent public key: %w", err)
	}

	ttl := time.Duration(0)
	if !approval.Deadline.IsZero() {
		ttl = time.Until(approval.Deadline)
	} else if opts.SessionTTL > 0 {
		ttl = opts.SessionTTL
	}
	if ttl > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ttl)
		defer cancel()
	}

	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !equalPublicKeys(key, authorized) {
				return nil, errors.New("host: unauthorized public key")
			}
			return nil, nil
		},
	}
	serverConfig.AddHostKey(conn.HostKey())

	audit := newAuditGate(conn, opts.AuditTimeout)
	go audit.RunAcks(ctx)

	sshConn, chans, reqs, err := ssh.NewServerConn(wsNetConn{Conn: conn}, serverConfig)
	if err != nil {
		return fmt.Errorf("host: ssh handshake: %w", err)
	}
	defer sshConn.Close()

	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = sshConn.Close()
		case <-stopped:
		}
	}()
	go ssh.DiscardRequests(reqs)

	svc := &sshService{
		ctx:   ctx,
		uuid:  randomUUID(),
		opts:  opts,
		log:   logger,
		audit: audit,
	}
	var wg sync.WaitGroup
	for newCh := range chans {
		wg.Add(1)
		go func(newCh ssh.NewChannel) {
			defer wg.Done()
			svc.handleChannel(newCh)
		}(newCh)
	}
	wg.Wait()
	return nil
}

// wsNetConn adapts the WebSocket byte stream to the net.Conn interface the
// SSH server expects. The WebSocket framing itself stays in proto.FrameConn.
type wsNetConn struct {
	*Conn
}

func (c wsNetConn) Close() error                       { c.Conn.Close(); return nil }
func (c wsNetConn) LocalAddr() net.Addr                { return wsAddr{} }
func (c wsNetConn) RemoteAddr() net.Addr               { return wsAddr{} }
func (c wsNetConn) SetDeadline(t time.Time) error      { return nil }
func (c wsNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c wsNetConn) SetWriteDeadline(t time.Time) error { return nil }

type wsAddr struct{}

func (wsAddr) Network() string { return "websocket" }
func (wsAddr) String() string  { return "quickrelay" }

func equalPublicKeys(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
}

func randomUUID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("host: crypto/rand unavailable: %v", err))
	}
	return hex.EncodeToString(buf)
}

func (s *sshService) handleChannel(newCh ssh.NewChannel) {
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
				if err := s.opts.SFTP(ch); err != nil {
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
func (s *sshService) runShell(ch ssh.Channel) {
	enc := &jsonLineWriter{w: ch}
	reader := bufio.NewReader(ch)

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
		go func(stderr *bufio.Reader) {
			for {
				line, err := stderr.ReadBytes('\n')
				if len(line) > 0 {
					if id := currentID.Load(); id != 0 {
						_ = enc.encode(shellResponse{ID: id, Stderr: string(line)})
					}
				}
				if err != nil {
					return
				}
			}
		}(started.stderr)
		return nil
	}
	defer func() {
		if sh != nil {
			killProcessTree(sh.cmd)
			sh.stdin.Close()
		}
	}()

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := string(line)
			if len(trimmed) > 0 {
				var req shellRequest
				if jsonErr := json.Unmarshal(line, &req); jsonErr != nil {
					_ = enc.encode(shellResponse{Error: "invalid json request"})
				} else if req.ID == 0 || req.Cmd == "" {
					_ = enc.encode(shellResponse{ID: req.ID, Error: "request needs id and cmd"})
				} else {
					s.handleShellRequest(enc, req, &sh, startShell, &currentID)
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *sshService) handleShellRequest(enc *jsonLineWriter, req shellRequest, sh **persistentShell, startShell func() error, currentID *atomic.Uint64) {
	ok := s.audit.begin(s.ctx, req.ID, req.Cmd)
	if !ok {
		_ = enc.encode(shellResponse{ID: req.ID, Error: "审计通道不可用，命令未执行"})
		return
	}
	exit := -1
	if req.Fresh {
		exit = s.runFresh(req, enc)
	} else {
		if err := startShell(); err != nil {
			_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
			exit = 127
		} else {
			currentID.Store(req.ID)
			var alive bool
			exit, alive = s.runPersistent(req, *sh, enc)
			currentID.Store(0)
			if !alive {
				*sh = nil
			}
		}
	}
	s.audit.result(req.ID, exit)
}

func (s *sshService) runPersistent(req shellRequest, sh *persistentShell, enc *jsonLineWriter) (exit int, alive bool) {
	if _, err := io.WriteString(sh.stdin, wrapShellCommand(req.Cmd, s.uuid, req.ID)+"\n"); err != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: fmt.Sprintf("write shell: %v", err)})
		return 127, false
	}
	for {
		line, err := sh.stdout.ReadBytes('\n')
		if len(line) > 0 {
			if seq, code, ok := parseSentinelLine(string(line)); ok && seq == req.ID {
				_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: code})
				return code, true
			}
			_ = enc.encode(shellResponse{ID: req.ID, Stdout: string(line)})
		}
		if err != nil {
			// A command such as "exit 3" terminates the shell itself. Report
			// the shell's own exit status; the next request starts a new one.
			code := exitCode(sh.cmd.Wait())
			_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: code})
			return code, false
		}
	}
}

func (s *sshService) runFresh(req shellRequest, enc *jsonLineWriter) int {
	cmd := freshExecCmd(req.Cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
		return 127
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
		return 127
	}
	if err := cmd.Start(); err != nil {
		_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: 127, Error: err.Error()})
		return 127
	}
	var wg sync.WaitGroup
	copyLines := func(r *bufio.Reader, stderr bool) {
		defer wg.Done()
		for {
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				if stderr {
					_ = enc.encode(shellResponse{ID: req.ID, Stderr: string(line)})
				} else {
					_ = enc.encode(shellResponse{ID: req.ID, Stdout: string(line)})
				}
			}
			if err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go copyLines(bufio.NewReader(stdout), false)
	go copyLines(bufio.NewReader(stderr), true)
	err = cmd.Wait()
	wg.Wait()
	exit := exitCode(err)
	_ = enc.encode(shellResponse{ID: req.ID, Done: true, Exit: exit})
	return exit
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
