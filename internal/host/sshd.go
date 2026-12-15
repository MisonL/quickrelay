package host

import (
	"bufio"
	"context"
	"crypto/ed25519"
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
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/proto"
)

// Options configure the embedded SSH server.
type Options struct {
	// SessionTTL bounds the whole session; zero means no local limit.
	SessionTTL time.Duration
	// Audit receives one record per executed command.
	Audit *Reporter
	// SFTP handles the sftp subsystem when set.
	SFTP func(ch ssh.Channel) error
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

// sshService carries per-session state for the embedded SSH server.
type sshService struct {
	uuid string
	opts Options
	log  *log.Logger
}

// Serve waits for the approved agent public key, then runs an SSH server over
// the WebSocket byte stream until the client disconnects, SessionTTL expires
// or ctx is cancelled.
func Serve(ctx context.Context, conn *Conn, opts Options) error {
	logger := opts.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	pubkeyStr, err := conn.WaitApproved(ctx)
	if err != nil {
		return err
	}
	authorized, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubkeyStr))
	if err != nil {
		return fmt.Errorf("host: parse agent public key: %w", err)
	}
	hostKey, err := newHostKey()
	if err != nil {
		return err
	}
	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !equalPublicKeys(key, authorized) {
				return nil, errors.New("host: unauthorized public key")
			}
			return nil, nil
		},
	}
	serverConfig.AddHostKey(hostKey)

	if opts.SessionTTL > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.SessionTTL)
		defer cancel()
	}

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

	svc := &sshService{uuid: randomUUID(), opts: opts, log: logger}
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

// wsNetConn adapts the WebSocket byte stream to the net.Conn interface
// expected by ssh.NewServerConn.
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

func newHostKey() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("host: generate host key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("host: host key signer: %w", err)
	}
	return signer, nil
}

func equalPublicKeys(a, b ssh.PublicKey) bool {
	return string(a.Marshal()) == string(b.Marshal())
}

func randomUUID() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		panic(fmt.Sprintf("host: crypto/rand unavailable: %v", err))
	}
	return hex.EncodeToString(raw)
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
			s.runPersistentShell(ch)
			return
		case "exec":
			var payload struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			if err := req.Reply(true, nil); err != nil {
				return
			}
			s.runFresh(ch, payload.Command)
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

// runPersistentShell pipes the long-lived shell process to the SSH channel
// and executes newline-delimited JSON commands received from the agent.
func (s *sshService) runPersistentShell(ch ssh.Channel) {
	sh, err := startPersistentShell()
	if err != nil {
		fmt.Fprintf(ch.Stderr(), "host: start shell: %v\n", err)
		return
	}
	defer killProcessTree(sh.cmd)
	defer sh.stdin.Close()

	var mu sync.Mutex
	pending := make(map[uint64]string)
	auditLine := func(line string) {
		seq, exit, ok := proto.ParseSentinelLine(line)
		if !ok {
			return
		}
		mu.Lock()
		text := pending[seq]
		delete(pending, seq)
		mu.Unlock()
		if text != "" && s.opts.Audit != nil {
			s.opts.Audit.ReportCommand(text, exit)
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyShellOutput(sh.stdout, ch, auditLine)
	}()
	go func() {
		defer wg.Done()
		copyShellOutput(sh.stderr, ch.Stderr(), nil)
	}()

	reader := bufio.NewReader(ch)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			var cmd proto.ShellCommand
			if json.Unmarshal(line, &cmd) == nil && cmd.Cmd != "" {
				mu.Lock()
				pending[cmd.Seq] = cmd.Cmd
				mu.Unlock()
				if _, werr := io.WriteString(sh.stdin, wrapShellCommand(cmd.Cmd, s.uuid, cmd.Seq)+"\n"); werr != nil {
					break
				}
			}
		}
		if err != nil {
			break
		}
	}
	killProcessTree(sh.cmd)
	wg.Wait()
}

// runFresh executes one command in a fresh process and reports its exit
// status over the SSH channel.
func (s *sshService) runFresh(ch ssh.Channel, command string) {
	cmd := freshExecCmd(command)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(ch.Stderr(), "host: exec stdout: %v\n", err)
		sendExitStatus(ch, 127)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		fmt.Fprintf(ch.Stderr(), "host: exec stderr: %v\n", err)
		sendExitStatus(ch, 127)
		return
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(ch.Stderr(), "host: exec start: %v\n", err)
		if s.opts.Audit != nil {
			s.opts.Audit.ReportCommand(command, 127)
		}
		sendExitStatus(ch, 127)
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, stdout)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch.Stderr(), stderr)
	}()
	err = cmd.Wait()
	wg.Wait()
	exit := exitCode(err)
	if s.opts.Audit != nil {
		s.opts.Audit.ReportCommand(command, exit)
	}
	sendExitStatus(ch, exit)
}

func copyShellOutput(r *bufio.Reader, dst io.Writer, onLine func(string)) {
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if onLine != nil {
				onLine(string(line))
			}
			if _, werr := dst.Write(line); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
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

func sendExitStatus(ch ssh.Channel, code int) {
	payload := ssh.Marshal(struct{ Status uint32 }{Status: uint32(code)})
	_, _ = ch.SendRequest("exit-status", false, payload)
}
