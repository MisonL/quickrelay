// Package host implements the user-side client: host-key generation, the
// wake-budgeted relay registration, the embedded SSH server and the
// persistent shell backend with two-phase auditing.
package host

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/proto"
	"github.com/MisonL/quickrelay/internal/serverurl"
)

// DefaultServerURL is baked at build time through -ldflags. Release builds
// always carry the deployed relay URL; a --server flag only overrides it for
// debugging.
var DefaultServerURL string

// Version is the build version reported to the relay.
var Version = "dev"

// Config configures a host client.
type Config struct {
	// ServerURL overrides the baked DefaultServerURL (debugging only).
	ServerURL string
	UI        UI
	// WakeBudget bounds the initial registration retries, covering PaaS cold
	// starts. Zero selects 90s.
	WakeBudget time.Duration
	// AllowLegacyFileAudit opts the session into the file audit family even
	// when the relay's registered frame did not declare
	// proto.CapabilityFileAudit. Default false keeps the negotiation refusal;
	// an operator sets it when the relay cannot be upgraded now and the risk
	// below is accepted: the refusal protects against relays from before kind
	// routing, which mis-record a kind:"file" start as an empty-text command
	// line and answer without a kind, turning every file begin into a
	// phantom audit outage. Against such a relay this opt-in trades correct
	// audit records for working transfers. See docs/known-limitations.md.
	AllowLegacyFileAudit bool
	// retryBackoff overrides the delay before the next registration attempt.
	// Zero selects the production backoff; the field exists so the retry
	// classification can be tested without waiting for the real delay.
	retryBackoff time.Duration
	// helloCapabilities overrides the capability list this host declares in
	// its hello. Nil selects the production set (hostHelloCapabilities); the
	// field exists so a test can dial the relay with an old-shape hello
	// without rewriting a production global (review X9).
	helloCapabilities []string
}

// ErrConnClosed reports that the relay connection ended before approval.
var ErrConnClosed = msg.HostConnClosed()

// ErrSessionExpired reports that the session hit its deadline locally. The
// relay tears the session down as well, but the host usually notices its own
// deadline first, so this sentinel is what tells the end apart from a lost
// connection.
var ErrSessionExpired = errors.New(msg.HostSessionExpired())

// RelayCloseError reports that the relay closed the session and carries the
// relay's wire-level close reason (for example "code-expired").
type RelayCloseError struct {
	Reason string
}

func (e *RelayCloseError) Error() string {
	return msg.HostRelayClosedSession(e.Reason)
}

// closeNotices explains the relay close reasons we can act on in the final
// stdout line. Reasons not listed here keep the relay's own text.
// closeNotices is a thin pointer into the msg table: the copy lives in
// internal/msg/host.go so a second language changes exactly one place.
func closeNotices(reason string) (string, bool) {
	return msg.HostCloseNotice(reason)
}

// relayEndReasons are the relay close reasons that are a normal end of the
// session rather than a failure. Per the exit-code policy these print on stdout
// with exit 0, the same regardless of whether the session was pending or active
// when the reason fired: an orderly agent exit, the session deadline, an
// expired pairing code, a relay restart, and the relay's protective teardown
// (output backpressure, control-queue overflow).
var relayEndReasons = map[string]bool{
	"agent-quit":            true,
	"agent-lost":            true,
	"host-lost":             true,
	"ttl":                   true,
	"code-expired":          true,
	"relay-shutdown":        true,
	"stream-backpressure":   true,
	"control-overflow":      true,
	"control-send-overflow": true,
}

// CloseNotice renders the end of a session for the person running host:
// recognized reasons get a Chinese next-step hint and known=true; any other
// error (or nil) keeps its own text and reports known=false.
func CloseNotice(err error) (text string, known bool) {
	if errors.Is(err, ErrSessionExpired) {
		return msg.HostSessionExpiredNotice(), true
	}
	var closed *RelayCloseError
	if errors.As(err, &closed) {
		if text, ok := closeNotices(closed.Reason); ok {
			return text, true
		}
	}
	if err == nil {
		return "", false
	}
	return err.Error(), false
}

// ErrHandshakeEnded marks an SSH handshake that stopped because the session
// itself ended (the relay closed it, or its deadline passed) rather than a
// protocol or key failure. The wrapped cause carries the close reason.
var ErrHandshakeEnded = errors.New(msg.HostHandshakeEnded())

// IsSessionExpired reports whether err means the session ran out of time,
// whether the host noticed its own deadline or the relay reported it. A pairing
// code that expired before approval is the same "ran out of time" end.
func IsSessionExpired(err error) bool {
	if errors.Is(err, ErrSessionExpired) {
		return true
	}
	var closed *RelayCloseError
	return errors.As(err, &closed) && (closed.Reason == "ttl" || closed.Reason == "code-expired")
}

// IsSessionEnd reports whether err is a normal end of the session rather than
// a failure: a deadline, a relay-internal teardown, or a handshake that stopped
// because the session ended. Protocol and key errors stay failures.
func IsSessionEnd(err error) bool {
	if errors.Is(err, ErrHandshakeEnded) || IsSessionExpired(err) {
		return true
	}
	var closed *RelayCloseError
	return errors.As(err, &closed) && relayEndReasons[closed.Reason]
}

// Diagnose renders an end or error for the diagnostic stderr line. A
// recognized relay reason becomes the same user-facing sentence when it
// already states the outcome, so "host: 运维端已断开，会话结束。" stays
// readable; other errors keep their original text unchanged.
func Diagnose(err error) string {
	text, known := CloseNotice(err)
	if known {
		return text
	}
	return err.Error()
}

// Approval is what the relay forwards once an agent is admitted.
type Approval struct {
	Pubkey   string
	Deadline time.Time
}

// Conn is one live registration against the relay. It carries the pairing
// code, the temporary SSH host key and, once paired, the byte stream that
// carries SSH traffic.
type Conn struct {
	fc       proto.FrameConn
	dispatch *proto.Dispatch
	ui       UI

	ctx    context.Context
	cancel context.CancelFunc

	id         string
	code       string
	signer     ssh.Signer
	hostPubkey string

	acks      chan Ack
	approved  chan struct{}
	done      chan struct{}
	auditSeen chan string

	// fileAuditOK records whether the relay's registered frame declared
	// proto.CapabilityFileAudit. Only a relay that declares it is known to
	// understand kind:"file" audit frames and kind-bearing acks; against any
	// other relay the host refuses file operations before sending (see the
	// audit gate), because a relay from before kind routing would mis-record
	// the frame as a command and the missing-kind ack would stall the begin
	// into the audit-outage pause. A relay that routes file frames without
	// advertising them is refused the same way: the handshake cannot tell them
	// apart. Set once at handshake; read by the file-audit gate.
	fileAuditOK bool

	// allowLegacyFileAudit carries the operator's --allow-legacy-file-audit
	// choice for this session. The audit gate consults fileFamilyAllowed,
	// which folds it into fileAuditOK; the negotiation note at handshake reads
	// both so the window line states what actually happens, not just what the
	// relay declared. Set once at handshake, alongside fileAuditOK.
	allowLegacyFileAudit bool

	mu        sync.Mutex
	approval  Approval
	err       error
	auditFail bool

	// refusedStarts and refusedResults hold one refusal channel for each
	// begin waiting on a start record and each result waiting on its ack,
	// keyed by (kind, id): a refusal that names the record closes exactly
	// that waiter's channel. Guarded by refusedMu. The two maps are separate
	// because the same (kind, id) is carried by a start and by its result.
	refusedMu      sync.Mutex
	refusedStarts  map[auditRefusalKey]chan struct{}
	refusedResults map[auditRefusalKey]chan struct{}
}

// auditRefusalKey identifies one audit record the relay refused: a start
// because the session already has the maximum number of pending audit
// records, or a result whose start is no longer pending.
type auditRefusalKey struct {
	kind string
	id   uint64
}

// Ack is one relay acknowledgement: Kind is "command" or "file", ID
// identifies the record within that kind, Phase is "start" or "result".
type Ack struct {
	Kind  string
	ID    uint64
	Phase string
}

type helloPayload struct {
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Version      string   `json:"version"`
	HostPubkey   string   `json:"host_pubkey"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// hostHelloCapabilities returns the capability set the host declares in its
// hello. Keep it in step with what this build really does: a capability may
// only be listed once the host actually honours it on the wire - and only
// while somebody on the other side reads it. file-audit is not in the list
// (review X8): no relay decision consumes the host's declaration, and the
// host's own probe is the relay's registered echo. pong stays: the heartbeat
// negotiation reads it. This is a function returning a fresh slice rather
// than a package variable (review X9): a caller must not be able to mutate
// the shared value, and old-shape hellos are simulated through
// Config.helloCapabilities instead of rewriting global state.
func hostHelloCapabilities() []string { return []string{proto.CapabilityPong} }

type registeredPayload struct {
	Code      string `json:"code"`
	SessionID string `json:"session_id"`
	// Capabilities is the relay's own advertisement, echoed back in the
	// frame that completes the host's registration. A relay that does not send
	// this field decodes to an empty list here, which is exactly what the
	// host's file-audit probe needs: no declaration means no
	// proto.CapabilityFileAudit, so the host refuses the file family before it
	// can send a frame that an unprepared relay would mis-record.
	Capabilities []string `json:"capabilities,omitempty"`
}

type ackPayload struct {
	Kind  string `json:"kind,omitempty"`
	ID    uint64 `json:"id"`
	Phase string `json:"phase,omitempty"`
}

type approvalPayload struct {
	Pubkey   string `json:"pubkey"`
	Deadline string `json:"deadline"`
}

type closePayload struct {
	Reason string `json:"reason"`
}

// permanentConnectError marks a dial failure that retrying within the wake
// budget cannot fix (connection refused, a DNS name that does not exist, an
// HTTP 4xx response). Connect reports it at once with a Chinese hint instead
// of burning the whole budget.
type permanentConnectError struct {
	hint string
	err  error
}

func (e *permanentConnectError) Error() string {
	return "host: " + e.hint + "：" + e.err.Error()
}

func (e *permanentConnectError) Unwrap() error { return e.err }

// dialFailure classifies a WebSocket dial error. Timeouts, HTTP 5xx responses
// and other transient failures stay retryable so PaaS cold starts are covered
// by the wake budget; permanent failures fail fast.
func dialFailure(err error, resp *http.Response) error {
	if isConnRefused(err) {
		return &permanentConnectError{
			hint: msg.HostHintConnRefused(),
			err:  err,
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return &permanentConnectError{
			hint: msg.HostHintDNSNotFound(),
			err:  err,
		}
	}
	if resp != nil && resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return &permanentConnectError{
			hint: msg.HostHintHTTPStatus(resp.StatusCode),
			err:  err,
		}
	}
	return msg.HostDialRelay(err)
}

// Connect dials the relay, registers the machine and waits up to the wake
// budget for the server to answer. It returns once the pairing code is shown.
func Connect(ctx context.Context, cfg Config) (*Conn, error) {
	server := strings.TrimSpace(cfg.ServerURL)
	if server == "" {
		server = strings.TrimSpace(DefaultServerURL)
	}
	if server == "" {
		return nil, errors.New(msg.HostNoBakedServer())
	}
	endpoint, err := wsEndpoint(server, "/ws/host")
	if err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, msg.HostGenerateKey(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, msg.HostKeySigner(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, msg.HostPublicKey(err)
	}
	hostPubkey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))

	budget := cfg.WakeBudget
	if budget <= 0 {
		budget = 90 * time.Second
	}
	deadline := time.Now().Add(budget)
	backoff := cfg.retryBackoff
	if backoff <= 0 {
		backoff = 500 * time.Millisecond
	}
	attempt := 0
	var lastErr error
	for {
		attempt++
		conn, err := connectOnce(ctx, endpoint, cfg, signer, hostPubkey)
		if err == nil {
			return conn, nil
		}
		var permanent *permanentConnectError
		if errors.As(err, &permanent) {
			return nil, permanent
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().Add(backoff).After(deadline) {
			return nil, msg.HostWakeTimeout(budget, attempt, lastErr)
		}
		if cfg.UI != nil {
			cfg.UI.ShowStatus(msg.HostWakeStatus(attempt + 1))
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

// permanentRegistrationReason reports whether a relay registration refusal is
// a host-side configuration or version problem. A rejected hello is always
// rejected again, so the wake budget would only delay the same error; the
// server-side capacity refusals (rate-limited, too-many-pending,
// registration-failed) clear on their own and stay retryable.
func permanentRegistrationReason(reason string) bool {
	return reason == "protocol-error" || strings.HasPrefix(reason, "protocol-error:")
}

func wsEndpoint(serverURL, path string) (string, error) {
	// Same validation the release gate runs (cmd/checkurl), so a value that
	// gets baked is a value this host will actually dial.
	u, err := serverurl.Parse(serverURL, "http", "https", "ws", "wss")
	if err != nil {
		return "", msg.HostServerURLInvalid(err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}

func connectOnce(parent context.Context, endpoint string, cfg Config, signer ssh.Signer, hostPubkey string) (*Conn, error) {
	ui := cfg.UI
	dialCtx, cancelDial := context.WithTimeout(parent, 10*time.Second)
	ws, resp, err := websocket.Dial(dialCtx, endpoint, nil)
	cancelDial()
	if err != nil {
		return nil, dialFailure(err, resp)
	}
	fc := proto.NewFrameConn(ws)
	ctx, cancel := context.WithCancel(parent)
	dispatch := proto.NewDispatch(fc)
	owned := false
	defer func() {
		if !owned {
			cancel()
			_ = dispatch.Close()
		}
	}()

	hostname, _ := os.Hostname()
	caps := cfg.helloCapabilities
	if caps == nil {
		caps = hostHelloCapabilities()
	}
	hello, _ := json.Marshal(helloPayload{
		Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Version: Version, HostPubkey: hostPubkey,
		Capabilities: caps,
	})
	hsCtx, cancelHS := context.WithTimeout(parent, 10*time.Second)
	defer cancelHS()
	if err := dispatch.SendControl(hsCtx, proto.Frame{Type: proto.FrameHello, JSON: hello}); err != nil {
		return nil, msg.HostSendHello(err)
	}
	f, err := dispatch.ReadControl(hsCtx)
	if err != nil {
		return nil, msg.HostReadRegistered(err)
	}
	if f.Type == proto.FrameClose {
		var cp closePayload
		_ = json.Unmarshal(f.JSON, &cp)
		if permanentRegistrationReason(cp.Reason) {
			return nil, &permanentConnectError{
				hint: msg.HostHintProtocolMismatch(),
				err:  msg.HostRegistrationRefusedCause(cp.Reason),
			}
		}
		return nil, msg.HostRegistrationRefused(cp.Reason)
	}
	if f.Type != proto.FrameRegistered {
		return nil, msg.HostUnexpectedFrame(f.Type, string(proto.FrameRegistered))
	}
	var reg registeredPayload
	if err := json.Unmarshal(f.JSON, &reg); err != nil || reg.Code == "" || reg.SessionID == "" {
		return nil, msg.HostMalformedRegistered(err)
	}

	c := &Conn{
		fc:          fc,
		dispatch:    dispatch,
		ui:          ui,
		ctx:         ctx,
		cancel:      cancel,
		id:          reg.SessionID,
		code:        reg.Code,
		signer:      signer,
		hostPubkey:  hostPubkey,
		fileAuditOK: proto.HasCapability(reg.Capabilities, proto.CapabilityFileAudit),
		// The opt-in is folded in here, at the single handshake assignment,
		// so the gate decision stays fixed for the whole connection (the same
		// invariant the fileAuditOK probe follows; see its field comment).
		allowLegacyFileAudit: cfg.AllowLegacyFileAudit,
		acks:                 make(chan Ack, 64),
		approved:             make(chan struct{}),
		done:                 make(chan struct{}),
		auditSeen:            make(chan string, 1),
	}
	owned = true
	if ui != nil {
		ui.Show(reg.Code)
		// One fixed two-line note whenever the relay did not declare the file
		// audit capability, naming the path this session takes: the branch
		// reads fileFamilyAllowed - the same verdict the audit gate consults
		// (review Y12) - so the note and the gate cannot disagree; inside this
		// !fileAuditOK branch that verdict is the operator's opt-in. Before
		// this the whole negotiation was invisible until a push failed.
		if !c.fileAuditOK {
			for _, line := range msg.HostFileAuditHandshakeNote(c.fileFamilyAllowed()) {
				ui.ShowStatus(line)
			}
		}
	}
	go c.readLoop()
	return c, nil
}

// Code returns the pairing code shown to the user.
func (c *Conn) Code() string { return c.code }

// SessionID returns the relay-side session identifier.
func (c *Conn) SessionID() string { return c.id }

// HostKey returns the temporary SSH host key bound into the session.
func (c *Conn) HostKey() ssh.Signer { return c.signer }

// HostPubkey returns the authorized_keys form of the host key.
func (c *Conn) HostPubkey() string { return c.hostPubkey }

// WaitApproved blocks until the relay forwards the approved agent key and
// the session deadline, then returns them.
func (c *Conn) WaitApproved(ctx context.Context) (Approval, error) {
	select {
	case <-c.approved:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.approval, nil
	case <-ctx.Done():
		return Approval{}, ctx.Err()
	case <-c.done:
		select {
		case <-c.approved:
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.approval, nil
		default:
		}
		return Approval{}, c.connErr()
	}
}

func (c *Conn) readLoop() {
	// The reason must be stored before done closes: callers use Done to know
	// that Err is final, and a reader racing the close would otherwise print
	// the generic "connection closed" line instead of the relay's reason.
	// Done therefore closes before the socket cleanup below.
	defer func() {
		close(c.done)
		c.fc.Close("")
	}()
	for {
		f, err := c.dispatch.ReadControl(c.ctx)
		if err != nil {
			if c.ctx.Err() != nil {
				c.setErr(c.ctx.Err())
			} else {
				c.setErr(msg.HostConnectionLost(err))
			}
			return
		}
		switch f.Type {
		case proto.FrameAgentPubkey:
			var ap approvalPayload
			if err := json.Unmarshal(f.JSON, &ap); err != nil || ap.Pubkey == "" {
				c.setErr(msg.HostMalformedPubkey())
				return
			}
			deadline, _ := time.Parse(time.RFC3339, ap.Deadline)
			c.mu.Lock()
			c.approval = Approval{Pubkey: ap.Pubkey, Deadline: deadline}
			c.mu.Unlock()
			select {
			case <-c.approved:
			default:
				close(c.approved)
			}
		case proto.FrameAck:
			var ack ackPayload
			if err := json.Unmarshal(f.JSON, &ack); err == nil {
				c.queueAck(Ack{Kind: ack.Kind, ID: ack.ID, Phase: ack.Phase})
			}
		case proto.FrameCmdError:
			var cp struct {
				Reason string `json:"reason"`
				Kind   string `json:"kind"`
				ID     uint64 `json:"id"`
			}
			_ = json.Unmarshal(f.JSON, &cp)
			// A refusal that names one record is not an audit outage: the
			// channel is fine and the session must stay usable, so it is
			// routed to the waiting operation instead of the hard-pause
			// channel. A per-session pending-cap refusal names the refused
			// start; a result-without-start refusal names the result whose
			// start is no longer pending (the close sweep already settled it
			// as unknown during teardown).
			if cp.Kind != "" {
				switch cp.Reason {
				case "too-many-pending":
					c.noteStartRefusal(cp.Kind, cp.ID)
					continue
				case "result-without-start":
					c.noteResultRefusal(cp.Kind, cp.ID)
					continue
				}
			}
			c.mu.Lock()
			c.auditFail = true
			c.mu.Unlock()
			if c.ui != nil {
				c.ui.ShowStatus(msg.HostAuditPaused(cp.Reason))
			}
			c.noteAuditFailure(cp.Reason)
		case proto.FrameClose:
			var cp closePayload
			_ = json.Unmarshal(f.JSON, &cp)
			c.setErr(&RelayCloseError{Reason: cp.Reason})
			return
		}
	}
}

func (c *Conn) setErr(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
}

func (c *Conn) connErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return ErrConnClosed
}

// Stream returns the SSH-facing byte stream. It is the only consumer of
// binary frames on this connection.
func (c *Conn) Stream() net.Conn { return c.dispatch.Stream() }

// Read implements io.Reader over the bridged byte stream.
func (c *Conn) Read(p []byte) (int, error) { return c.dispatch.Stream().Read(p) }

// Write implements io.Writer over the bridged byte stream.
func (c *Conn) Write(p []byte) (int, error) { return c.dispatch.Stream().Write(p) }

// SendControl writes one control frame through the session's Dispatch. Tests
// that build a bare Conn without a Dispatch fall back to the FrameConn.
func (c *Conn) SendControl(ctx context.Context, f proto.Frame) error {
	if c.dispatch != nil {
		return c.dispatch.SendControl(ctx, f)
	}
	return c.fc.WriteFrame(ctx, f)
}

// Acks exposes relay acknowledgements for the audit gate.
func (c *Conn) Acks() <-chan Ack { return c.acks }

// Done is closed once the connection ended. Err reports the final reason, so
// a caller that waits on Done reads a settled error instead of racing the
// read loop.
func (c *Conn) Done() <-chan struct{} { return c.done }

// ErrAfter waits up to timeout for the connection to end and returns the
// final error, or nil while it is still alive. The timeout bounds the wait
// when the read loop is wedged, so an interrupted host still gets to print.
func (c *Conn) ErrAfter(timeout time.Duration) error {
	if timeout <= 0 {
		return c.Err()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-c.done:
		return c.connErr()
	case <-timer.C:
		select {
		case <-c.done:
			return c.connErr()
		default:
			return nil
		}
	}
}

// queueAck hands one relay acknowledgement to the audit gate. It blocks
// instead of dropping when the buffer is full: a dropped start ack would
// soft-pause the session and a dropped result ack would hard-pause it, both
// for reasons the relay never caused. Backpressure through the frame reader
// is the correct response, and the connection context unblocks a session that
// is already ending.
func (c *Conn) queueAck(a Ack) {
	if c.ctx == nil {
		c.acks <- a
		return
	}
	select {
	case c.acks <- a:
	case <-c.ctx.Done():
	}
}

// Err returns the reason the relay connection ended, or nil while it is
// still alive.
func (c *Conn) Err() error {
	select {
	case <-c.done:
		return c.connErr()
	default:
		return nil
	}
}

// AuditSeen reports a cmd-error control frame from the relay. The audit gate
// uses it to pause command execution after the relay fails to persist a
// start record.
func (c *Conn) AuditSeen() <-chan string { return c.auditSeen }

// noteAuditFailure publishes an audit-outage reason to the audit gate without
// ever blocking the read loop. The channel holds one unread reason; a newer
// reason replaces it. A blocking hand-off here would stall the whole read
// loop behind it (acks, the relay's close frame, the Dispatch control queue),
// turning a dead audit channel into a dead connection.
func (c *Conn) noteAuditFailure(reason string) {
	select {
	case c.auditSeen <- reason:
		return
	default:
	}
	// The slot still holds an unread reason: replace it with the newest one.
	select {
	case <-c.auditSeen:
	default:
	}
	select {
	case c.auditSeen <- reason:
	default:
	}
}

// watchStartRefusal registers the calling begin's interest in the refusal of
// exactly one start (kind, id) and returns a channel closed when the relay
// refuses it. The begin must call this before sending its start frame: the
// refusal is routed by (kind, id), so the wake-up can never be consumed by a
// different waiting begin (a shared token would let that happen, leaving this
// begin to sit out the audit timeout and soft-pause the whole session). The
// caller removes the registration with unwatchStartRefusal when it returns.
func (c *Conn) watchStartRefusal(kind string, id uint64) <-chan struct{} {
	return c.watchRefusal(&c.refusedStarts, kind, id)
}

// watchResultRefusal is watchStartRefusal for a result: it registers the
// calling result's interest in the relay's refusal of exactly one result
// (kind, id). The relay refuses a result whose start is no longer pending
// (the session's close sweep already settled the record as unknown); naming
// the record lets that one wait finish without pausing the whole session.
func (c *Conn) watchResultRefusal(kind string, id uint64) <-chan struct{} {
	return c.watchRefusal(&c.refusedResults, kind, id)
}

// watchRefusal registers one refusal watcher in the given map.
func (c *Conn) watchRefusal(target *map[auditRefusalKey]chan struct{}, kind string, id uint64) <-chan struct{} {
	key := auditRefusalKey{kind: kind, id: id}
	c.refusedMu.Lock()
	defer c.refusedMu.Unlock()
	if *target == nil {
		*target = make(map[auditRefusalKey]chan struct{})
	}
	ch, ok := (*target)[key]
	if !ok {
		ch = make(chan struct{})
		(*target)[key] = ch
	}
	return ch
}

// unwatchStartRefusal drops a begin's refusal registration once it has
// returned (acknowledged, refused, timed out or cancelled).
func (c *Conn) unwatchStartRefusal(kind string, id uint64) {
	c.unwatchRefusal(&c.refusedStarts, kind, id)
}

// unwatchResultRefusal drops a result's refusal registration once it has
// returned (acknowledged, refused, timed out or cancelled).
func (c *Conn) unwatchResultRefusal(kind string, id uint64) {
	c.unwatchRefusal(&c.refusedResults, kind, id)
}

// unwatchRefusal drops one refusal registration.
func (c *Conn) unwatchRefusal(target *map[auditRefusalKey]chan struct{}, kind string, id uint64) {
	c.refusedMu.Lock()
	delete(*target, auditRefusalKey{kind: kind, id: id})
	c.refusedMu.Unlock()
}

// noteStartRefusal records one refused start by closing the channel its
// waiting begin registered. A refusal for a start nobody waits on (the begin
// already returned) is dropped: nothing could consume it and the entry would
// linger in the map.
func (c *Conn) noteStartRefusal(kind string, id uint64) {
	c.noteRefusal(&c.refusedStarts, kind, id)
}

// noteResultRefusal records one refused result by closing the channel its
// waiting result registered. A refusal for a result nobody waits on (the wait
// already returned) is dropped.
func (c *Conn) noteResultRefusal(kind string, id uint64) {
	c.noteRefusal(&c.refusedResults, kind, id)
}

// noteRefusal closes the refusal channel registered for one record.
func (c *Conn) noteRefusal(target *map[auditRefusalKey]chan struct{}, kind string, id uint64) {
	key := auditRefusalKey{kind: kind, id: id}
	c.refusedMu.Lock()
	defer c.refusedMu.Unlock()
	ch, ok := (*target)[key]
	if !ok {
		return
	}
	delete(*target, key)
	close(ch)
}

// AuditFailed reports whether the relay has refused a start record.
func (c *Conn) AuditFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.auditFail
}

// SupportsFileAudit reports whether the relay declared proto.CapabilityFileAudit
// in its registered frame, i.e. whether it is known to route kind:"file" audit
// frames and ack them with the kind. It is fixed by the handshake. The value
// keeps the strict meaning "what the relay declared" (an opted-in session via
// --allow-legacy-file-audit stays false here), and it is read by tests and
// diagnostics only (review Y7: no production call site). The audit gate's
// decision point is fileFamilyAllowed below, never SupportsFileAudit alone,
// because the gate must also honour the operator opt-in; do not switch the
// gate back to this method (a mutation of exactly that shape turns the
// negotiation tests red). The command family is unaffected either way.
func (c *Conn) SupportsFileAudit() bool { return c.fileAuditOK }

// fileFamilyAllowed reports whether the file audit family may run on this
// session: the relay declared proto.CapabilityFileAudit at handshake, or the
// operator passed --allow-legacy-file-audit. The audit gate consults this,
// never SupportsFileAudit alone, so the opt-in has exactly one place where it
// changes behavior. SupportsFileAudit keeps its strict meaning (what the relay
// declared) so the refusal copy and the handshake note stay truthful: an
// opted-in session admits the file family while still knowing the relay never
// advertised it.
func (c *Conn) fileFamilyAllowed() bool { return c.fileAuditOK || c.allowLegacyFileAudit }

// Close tears down the relay connection.
func (c *Conn) Close() {
	c.cancel()
	if c.dispatch != nil {
		_ = c.dispatch.Close()
	}
	_ = c.fc.Close("host-exit")
}

func (c *Conn) readerRunning() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

var _ io.ReadWriter = (*Conn)(nil)
