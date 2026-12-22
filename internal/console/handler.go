// Package console implements the server-side web console: administrator
// login with a failure budget, code-gated pairing approval, link reissue,
// the audit view and the binary download page.
package console

import (
	"embed"
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MisonL/quickrelay/internal/clientip"
	"github.com/MisonL/quickrelay/internal/msg"
	"github.com/MisonL/quickrelay/internal/relay"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

// maxConsoleFormBytes bounds login and approval form bodies. The forms carry
// only short credential fields; 64 KiB leaves room for padded input while
// keeping an oversized body from being read into memory.
const maxConsoleFormBytes = 64 << 10

// consoleCSP locks the embedded pages down to their inline stylesheet: no
// scripts, images or third-party frames, and forms may only post to this
// origin.
const consoleCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// consoleHSTS is sent only when the external URL is HTTPS; a browser that
// reaches the console over plain HTTP must not pin itself to HSTS.
const consoleHSTS = "max-age=31536000"

// AuditRecord is one historical session as exposed to the audit view.
type AuditRecord struct {
	SessionID   string
	Hostname    string
	State       relay.SessionState
	CreatedAt   string
	ClosedAt    string
	CloseReason string
}

// CmdRecord is one executed command as exposed to the audit view. Status is
// "unknown" when no exit code could be reported: the session ended before the
// result arrived, or the host reported the command as interrupted, in which
// case Reason carries the host's note.
type CmdRecord struct {
	SessionID string
	ID        uint64
	Text      string
	Exit      int
	Status    string
	Reason    string
	At        string
}

// FileRecord is one audited file transfer as exposed to the audit view. Dir
// is "push" (upload) or "pull" (download); Status is "completed", "failed"
// or "unknown". An unknown record has two causes, and Reason tells them
// apart: a session that dropped before the result arrived leaves no reason,
// while a record the relay settled on restart carries "relay-restart". A
// failed record's Reason is the one-line failure text.
type FileRecord struct {
	SessionID     string
	ID            uint64
	Dir           string
	Path          string
	Target        string
	Bytes         int64
	BytesSet      bool
	SHA256        string
	SHA256Skipped string
	Status        string
	Reason        string
	At            string
}

// DirLabel renders the transfer direction for the console.
func (f FileRecord) DirLabel() string {
	return msg.ConsoleDirLabel(f.Dir)
}

// BytesLabel renders the transferred byte count; an interrupted transfer has
// no known count, so it must not read as zero.
func (f FileRecord) BytesLabel() string {
	// Destructive FileCmd records carry no byte count; only moves do.
	if f.Status == "unknown" || !f.BytesSet {
		return "-"
	}
	return strconv.FormatInt(f.Bytes, 10)
}

// PathLabel renders the remote path, adding the rename/link target when the
// operation has one.
func (f FileRecord) PathLabel() string {
	if f.Target == "" {
		return f.Path
	}
	return f.Path + " → " + f.Target
}

// SHA256Short renders the first 16 hex characters, or the skip reason when
// no checksum was computed. Unknown outcomes show "-".
func (f FileRecord) SHA256Short() string {
	if f.Status == "unknown" {
		return "-"
	}
	if f.SHA256Skipped != "" {
		return "未计算（" + f.SHA256Skipped + "）"
	}
	if f.SHA256 == "" {
		return "-"
	}
	if len(f.SHA256) > 16 {
		return f.SHA256[:16]
	}
	return f.SHA256
}

// StatusLabel translates the transfer outcome for the console.
func (f FileRecord) StatusLabel() string {
	return msg.ConsoleFileStatusLabel(f.Status)
}

// formatReasonLabel renders one reason the console way: a known code shows its
// label with the wire value in parentheses so operators can still match logs;
// an unknown reason stays as it came. The copy lives in the msg table.
func formatReasonLabel(reason string) string {
	return msg.ConsoleReasonLabel(reason)
}

// ReasonLabel renders the failure reason of a file record. A record without
// one (a completed transfer, or a host that does not report a reason) shows
// a dash like the other empty columns.
func (f FileRecord) ReasonLabel() string {
	if f.Reason == "" {
		return "-"
	}
	return formatReasonLabel(f.Reason)
}

// StatusLabel translates the command outcome for the audit page.
func (c CmdRecord) StatusLabel() string {
	return msg.ConsoleCmdStatusLabel(c.Status)
}

// ExitLabel renders the exit code column; an unfinished command has no exit
// code yet, so running and unknown both show "-".
func (c CmdRecord) ExitLabel() string {
	if c.Status == "running" || c.Status == "unknown" {
		return "-"
	}
	return strconv.Itoa(c.Exit)
}

// ReasonLabel renders the optional outcome note (the interruption reason the
// host reported), or a dash when there is none.
func (c CmdRecord) ReasonLabel() string {
	if c.Reason == "" {
		return "-"
	}
	return c.Reason
}

// auditRowLimit bounds one command or file table on the audit page. The JSONL
// remains the complete record; the page keeps the newest rows of a long
// session instead of growing without bound.
const auditRowLimit = 200

// stateLabel translates a session state for both console pages.
func stateLabel(state relay.SessionState) string {
	switch state {
	case relay.StatePending:
		return msg.ConsoleStatePending()
	case relay.StateApproved:
		return msg.ConsoleStateApproved()
	case relay.StateActive:
		return msg.ConsoleStateActive()
	case relay.StateClosed:
		return msg.ConsoleStateClosed()
	default:
		return string(state)
	}
}

// utcTime renders a time column in UTC with an explicit zone, matching the
// UTC timestamps written to audit.jsonl.
func utcTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// tokenTTLText renders the effective one-time link lifetime for the console
// page: the token TTL capped by the session TTL. It says "最长" because a
// reissued link near the session deadline expires even sooner.
func tokenTTLText(d time.Duration) string {
	if d <= 0 {
		return msg.ConsoleTTLServerDefault()
	}
	if d%time.Minute == 0 {
		return msg.ConsoleTTLMinutes(int(d / time.Minute))
	}
	if d%time.Second == 0 {
		return msg.ConsoleTTLSeconds(int(d / time.Second))
	}
	return msg.ConsoleTTLDuration(d)
}

// platformLabel renders a host's GOOS/GOARCH pair in a readable platform
// label (Windows x64 / Linux x86_64 / macOS arm64) instead of the raw Go
// values. os and arch come from the host hello, so both are run through the
// same control/Cf cleanup as the relay ingress before matching or display:
// the unknown-pair fallback must not pass bidi overrides or control characters
// into the pending approval list.
func platformLabel(goos, goarch string) string {
	goos = relay.SanitizeDisplayText(goos)
	goarch = relay.SanitizeDisplayText(goarch)
	var osLabel string
	switch goos {
	case "windows":
		osLabel = "Windows"
	case "linux":
		osLabel = "Linux"
	case "darwin":
		osLabel = "macOS"
	default:
		return goos + "/" + goarch
	}
	var archLabel string
	switch goarch {
	case "amd64":
		if goos == "windows" {
			archLabel = "x64"
		} else {
			archLabel = "x86_64"
		}
	case "arm64":
		archLabel = "arm64"
	default:
		return goos + "/" + goarch
	}
	return osLabel + " " + archLabel
}

// auditTime renders an RFC3339 string from the audit log in the same UTC
// form. Unparsable legacy values stay as-is with a marker: appending "UTC"
// would present an unknown timestamp as if its zone were known.
func auditTime(raw string) string {
	if raw == "" {
		return "-"
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return msg.ConsoleTimeUnparsable(raw)
	}
	return utcTime(t)
}

// CloseReasonLabel renders a session close reason for the console in Chinese,
// keeping the wire value in parentheses so operators can still match logs.
func CloseReasonLabel(reason string) string {
	if reason == "" {
		return ""
	}
	return formatReasonLabel(reason)
}

// AuditReader supplies persisted audit data to the console.
type AuditReader interface {
	Sessions() []AuditRecord
	Commands(sessionID string) []CmdRecord
	Files(sessionID string) []FileRecord
}

// EventSink receives redacted console operations for the audit log.
type EventSink interface {
	RecordConsoleEvent(event string) error
}

// templateFuncs maps the view helpers into the templates.
var templateFuncs = template.FuncMap{
	"utcTime":          utcTime,
	"auditTime":        auditTime,
	"stateLabel":       stateLabel,
	"closeReasonLabel": CloseReasonLabel,
	"platformLabel":    platformLabel,
}

// Mux is the console's HTTP handler. Use SetLogger to route the redacted
// action log.
type Mux struct {
	store         *relay.Store
	audit         AuditReader
	auth          *authState
	tmpl          *template.Template
	mux           *http.ServeMux
	log           *log.Logger
	eventSink     EventSink
	trustedHeader string

	downloadsMu  sync.RWMutex
	downloads    map[string]downloadEntry
	downloadDir  string
	downloadOnce sync.Once
}

// NewMux builds the console routes. Every session-listing or state-changing
// route requires an authenticated console cookie; every POST also requires a
// same-origin Origin header.
func NewMux(st *relay.Store, audit AuditReader, cfg AuthConfig) *Mux {
	auth := newAuthState(cfg)
	// The external URL's scheme is the single source of truth for whether the
	// console runs behind TLS; the cookie's Secure attribute follows it.
	auth.secureCookie = secureCookieFor(st.ExternalURL())
	m := &Mux{
		store:         st,
		audit:         audit,
		auth:          auth,
		tmpl:          template.Must(template.New("").Funcs(templateFuncs).ParseFS(templateFS, "templates/*.tmpl")),
		mux:           http.NewServeMux(),
		log:           log.New(io.Discard, "", 0),
		trustedHeader: cfg.TrustedProxyHeader,
	}
	m.mux.HandleFunc("GET /login", m.handleLoginGet)
	m.mux.HandleFunc("POST /login", m.requireOrigin(m.handleLoginPost))
	m.mux.HandleFunc("GET /console", m.requireAuth(m.handleConsole))
	m.mux.HandleFunc("POST /console/approve", m.requireAuth(m.requireOrigin(m.handleApprove)))
	m.mux.HandleFunc("POST /console/reissue", m.requireAuth(m.requireOrigin(m.handleReissue)))
	m.mux.HandleFunc("POST /console/reissue/confirm", m.requireAuth(m.requireOrigin(m.handleReissueConfirm)))
	m.mux.HandleFunc("GET /console/audit", m.requireAuth(m.handleAudit))
	m.mux.HandleFunc("GET /console/download", m.requireAuth(m.handleDownload))
	m.mux.HandleFunc("POST /console/logout", m.requireAuth(m.requireOrigin(m.handleLogout)))
	return m
}

// SetLogger sets the destination of the redacted console action log.
func (m *Mux) SetLogger(l *log.Logger) {
	if l != nil {
		m.log = l
	}
}

// SetEventSink wires console operations into the persistent audit log.
func (m *Mux) SetEventSink(sink EventSink) {
	m.eventSink = sink
}

// Secure reports whether console cookies and HSTS follow an HTTPS external
// URL. The server root uses it to wrap the whole handler, so timed-out
// responses carry the same headers as responses the console writes itself.
func (m *Mux) Secure() bool {
	return m.auth.secureCookie
}

// SecurityHeaders applies the headers that belong to every console response,
// including redirects, 401/404/413 errors and the timeout handler's 503.
// CSP and X-Frame-Options stay page-only (see writePage); this wrapper does
// not know whether the body will be a page.
func SecurityHeaders(next http.Handler, https bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if https {
			w.Header().Set("Strict-Transport-Security", consoleHSTS)
		}
		next.ServeHTTP(w, r)
	})
}

// ServeHTTP implements http.Handler. Download paths are checked for
// traversal before ServeMux can redirect them to a cleaned path. POST bodies
// are capped before any handler reads them, so an oversized form cannot make
// the server buffer it.
func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if m.auth.secureCookie {
		w.Header().Set("Strict-Transport-Security", consoleHSTS)
	}
	if strings.HasPrefix(r.URL.Path, "/dl/") && !ValidDownloadPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxConsoleFormBytes)
	}
	m.mux.ServeHTTP(w, r)
}

// writeFormError maps a form parse failure to a client error. An oversized
// body gets 413; malformed encoding stays 400.
func writeFormError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, msg.ConsoleErrBodyTooLarge(), http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, msg.ConsoleErrFormBad(), http.StatusBadRequest)
}

// ValidDownloadPath rejects dot segments and empty segments under /dl/. The
// server root calls it before its ServeMux can clean (and redirect) the raw
// request path; the console wrapper keeps the same check as defense in depth.
func ValidDownloadPath(path string) bool {
	rest := strings.TrimPrefix(path, "/dl/")
	if rest == "" {
		return false
	}
	for _, segment := range strings.Split(rest, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (m *Mux) emit(event string) {
	if m.eventSink == nil {
		return
	}
	if err := m.eventSink.RecordConsoleEvent(event); err != nil {
		m.log.Printf("console: audit event %q failed: %v", event, err)
	}
}

// requireAuth redirects browser GETs to the login page and answers
// state-changing requests with 401 when no valid console cookie is present.
func (m *Mux) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !m.auth.authenticated(r) {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			http.Error(w, msg.ConsoleErrUnauthenticated(), http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// requireOrigin rejects cross-site POSTs (and requests without an Origin).
func (m *Mux) requireOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, msg.ConsoleErrCrossSite(), http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

type consolePage struct {
	Pending          []*relay.Session
	Approved         []*relay.Session
	Active           []*relay.Session
	RemoteURL        string
	TokenTTL         string
	Error            string
	DownloadsEnabled bool
}

type loginPage struct {
	Error string
}

// reissuePage is the no-script confirmation step for revoking the current
// link. CSP forbids inline handlers, so the warning is a page of its own
// instead of an onsubmit confirm.
type reissuePage struct {
	SessionID string
	Hostname  string
	Deadline  time.Time
}

type auditPage struct {
	Records           []AuditRecord
	Commands          map[string][]CmdRecord
	Files             map[string][]FileRecord
	CommandsTruncated map[string]bool
	FilesTruncated    map[string]bool
	AuditRowLimit     int
	Unavailable       bool
	DownloadsEnabled  bool
}

func (m *Mux) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	m.writePage(w, http.StatusOK, "login.tmpl", loginPage{})
}

func (m *Mux) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	ip := clientip.ClientIP(r, m.trustedHeader)
	if !m.auth.guard.allowed(ip) {
		m.log.Printf("console: login throttled")
		m.emit("login-throttled")
		http.Error(w, msg.ConsoleErrThrottled(), http.StatusTooManyRequests)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeFormError(w, err)
		return
	}
	if !m.auth.acquire() {
		m.log.Printf("console: login verification budget exhausted")
		m.emit("login-throttled")
		http.Error(w, msg.ConsoleErrLoginBusy(), http.StatusTooManyRequests)
		return
	}
	ok := m.auth.verify(r.PostFormValue("password"))
	m.auth.release()
	if !ok {
		m.auth.guard.failure(ip)
		m.log.Printf("console: login rejected")
		m.emit("login-failed")
		m.writePage(w, http.StatusUnauthorized, "login.tmpl", loginPage{Error: msg.ConsoleErrWrongPassword()})
		return
	}
	m.auth.guard.success(ip)
	m.auth.issueCookie(w, r)
	m.log.Printf("console: login accepted")
	m.emit("login-accepted")
	http.Redirect(w, r, "/console", http.StatusFound)
}

func (m *Mux) handleConsole(w http.ResponseWriter, r *http.Request) {
	m.writePage(w, http.StatusOK, "console.tmpl", m.page(""))
}

// handleLogout clears the console cookie so the browser session ends before
// its signed expiry. The clearing cookie mirrors the login cookie's flags,
// Secure included: a mismatch would let the browser keep the old cookie.
func (m *Mux) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.auth.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
	m.log.Printf("console: logout")
	m.emit("logout")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (m *Mux) handleApprove(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeFormError(w, err)
		return
	}
	id := r.PostFormValue("session_id")
	// Pairing codes are uppercase XXXX-XX; accept a lowercase entry or one with
	// stray spaces (common when pasted) without weakening the constant-time
	// comparison (the store still compares the string it is given). The dash
	// separator is significant, so only whitespace is removed.
	code := strings.ToUpper(strings.Join(strings.Fields(r.PostFormValue("code")), ""))
	if id == "" || code == "" {
		http.Error(w, msg.ConsoleErrMissingApproveFields(), http.StatusBadRequest)
		return
	}
	token, err := m.store.Approve(id, code)
	if err != nil {
		m.log.Printf("console: approve failed for session %s: %v", relay.Fingerprint(id), err)
		m.emit("approve-failed")
		switch {
		case errors.Is(err, relay.ErrSessionNotFound):
			http.Error(w, msg.ConsoleErrSessionNotFound(), http.StatusNotFound)
		case errors.Is(err, relay.ErrCodeMismatch):
			m.writePage(w, http.StatusBadRequest, "console.tmpl", m.page(msg.ConsoleErrCodeMismatch()))
		case errors.Is(err, relay.ErrCodeExpired):
			m.writePage(w, http.StatusBadRequest, "console.tmpl", m.page(msg.ConsoleErrCodeExpired()))
		case errors.Is(err, relay.ErrInvalidState):
			m.writePage(w, http.StatusConflict, "console.tmpl", m.page(msg.ConsoleErrInvalidState()))
		default:
			http.Error(w, msg.ConsoleErrApproveFailed(), http.StatusInternalServerError)
		}
		return
	}
	m.log.Printf("console: approved session %s token-fp %s", relay.Fingerprint(id), relay.Fingerprint(token))
	m.emit("approve session " + relay.Fingerprint(id))
	page := m.page("")
	page.RemoteURL = LinkFor(m.store.ExternalURL(), token)
	m.writePage(w, http.StatusOK, "console.tmpl", page)
}

// handleReissue is the first step of the two-step reissue: it validates that
// the session can be reissued and renders the confirmation page without
// touching the current link. The browser's CSP forbids inline scripts, so the
// warning cannot be an onsubmit confirm; the second POST to
// /console/reissue/confirm performs the change.
func (m *Mux) handleReissue(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeFormError(w, err)
		return
	}
	id := r.PostFormValue("session_id")
	if id == "" {
		http.Error(w, msg.ConsoleErrMissingSessionID(), http.StatusBadRequest)
		return
	}
	if err := m.store.ReissueCheck(id); err != nil {
		m.reissueFailure(w, id, err)
		return
	}
	sess, ok := m.store.Get(id)
	if !ok {
		http.Error(w, msg.ConsoleErrSessionNotFound(), http.StatusNotFound)
		return
	}
	m.writePage(w, http.StatusOK, "reissue.tmpl", reissuePage{
		SessionID: sess.ID,
		Hostname:  sess.Hostname,
		Deadline:  sess.Deadline,
	})
}

// handleReissueConfirm is the second step: it revokes the current link and
// issues a new one.
func (m *Mux) handleReissueConfirm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeFormError(w, err)
		return
	}
	id := r.PostFormValue("session_id")
	if id == "" {
		http.Error(w, msg.ConsoleErrMissingSessionID(), http.StatusBadRequest)
		return
	}
	token, err := m.store.IssueNewLink(id)
	if err != nil {
		m.reissueFailure(w, id, err)
		return
	}
	m.log.Printf("console: reissued session %s token-fp %s", relay.Fingerprint(id), relay.Fingerprint(token))
	m.emit("reissue session " + relay.Fingerprint(id))
	page := m.page("")
	page.RemoteURL = LinkFor(m.store.ExternalURL(), token)
	m.writePage(w, http.StatusOK, "console.tmpl", page)
}

// reissueFailure maps a failed reissue admission to the console response and
// records the redacted audit event.
func (m *Mux) reissueFailure(w http.ResponseWriter, id string, err error) {
	m.log.Printf("console: reissue failed for session %s: %v", relay.Fingerprint(id), err)
	m.emit("reissue-failed")
	switch {
	case errors.Is(err, relay.ErrSessionNotFound):
		http.Error(w, msg.ConsoleErrSessionNotFound(), http.StatusNotFound)
	case errors.Is(err, relay.ErrInvalidState):
		m.writePage(w, http.StatusConflict, "console.tmpl", m.page(msg.ConsoleErrReissueState()))
	default:
		http.Error(w, msg.ConsoleErrReissueFailed(), http.StatusInternalServerError)
	}
}

func (m *Mux) page(errMsg string) consolePage {
	return consolePage{
		Pending:          m.store.Pending(),
		Approved:         m.store.Approved(),
		Active:           m.store.Active(),
		TokenTTL:         tokenTTLText(m.store.LinkTTL()),
		Error:            errMsg,
		DownloadsEnabled: m.DownloadsEnabled(),
	}
}

// LinkFor builds the display-only remote link. Agents parse the token from
// the fragment locally; the server never serves a token-bearing route.
//
// The link is built with net/url so that the token *replaces* any fragment the
// base URL carries: an operator who copies --external-url out of a
// documentation page gets one ending in "#section", and a concatenated
// "#section/#token=…" is one fragment that does not start with "token=", which
// the agent rejects. The base path (kept in its escaped form) and query
// survive, normalised to exactly one trailing separator.
func LinkFor(external, token string) string {
	u, err := url.Parse(external)
	if err != nil {
		// Unreachable for a validated base URL; fall back to the plain
		// concatenation rather than dropping the link.
		return strings.TrimRight(external, "/") + "/#token=" + token
	}
	escaped := strings.TrimRight(u.EscapedPath(), "/") + "/"
	if decoded, decErr := url.PathUnescape(escaped); decErr == nil {
		u.Path, u.RawPath = decoded, escaped
	} else {
		u.Path, u.RawPath = escaped, ""
	}
	u.Fragment = "token=" + token
	u.RawFragment = ""
	return u.String()
}

// writePage sends a console page with the admin headers in place before the
// status line, so failure pages written with a non-200 status carry them too.
// Every console page can show a pending pairing code, an audited command or a
// one-time link, so none of them may be cached or leak a Referer to a third
// party the page links or redirects to.
func (m *Mux) writePage(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", consoleCSP)
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	if err := m.tmpl.ExecuteTemplate(w, name, data); err != nil {
		m.log.Printf("console: render %s failed: %v", name, err)
	}
}

func (m *Mux) handleAudit(w http.ResponseWriter, r *http.Request) {
	data := auditPage{
		Commands:          make(map[string][]CmdRecord),
		Files:             make(map[string][]FileRecord),
		CommandsTruncated: make(map[string]bool),
		FilesTruncated:    make(map[string]bool),
		AuditRowLimit:     auditRowLimit,
		DownloadsEnabled:  m.DownloadsEnabled(),
	}
	if m.audit != nil {
		if checker, ok := m.audit.(interface{ AuditUnavailable() bool }); ok {
			data.Unavailable = checker.AuditUnavailable()
		}
		data.Records = m.audit.Sessions()
		for _, rec := range data.Records {
			cmds := m.audit.Commands(rec.SessionID)
			if len(cmds) > auditRowLimit {
				cmds = cmds[len(cmds)-auditRowLimit:]
				data.CommandsTruncated[rec.SessionID] = true
			}
			data.Commands[rec.SessionID] = cmds

			files := m.audit.Files(rec.SessionID)
			if len(files) > auditRowLimit {
				files = files[len(files)-auditRowLimit:]
				data.FilesTruncated[rec.SessionID] = true
			}
			data.Files[rec.SessionID] = files
		}
	}
	m.writePage(w, http.StatusOK, "audit.tmpl", data)
}
