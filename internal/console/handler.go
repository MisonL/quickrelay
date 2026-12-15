// Package console implements the server-side web console: administrator
// login, the pending/active session lists, pairing approval, the audit view
// and the binary download page.
package console

import (
	"embed"
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/MisonL/quickrelay/internal/relay"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

// AuditRecord is one historical session as exposed to the audit view.
type AuditRecord struct {
	SessionID   string
	Hostname    string
	State       relay.SessionState
	CreatedAt   string
	ClosedAt    string
	CloseReason string
}

// CmdRecord is one executed command as exposed to the audit view.
type CmdRecord struct {
	SessionID string
	Text      string
	Exit      int
	At        string
}

// AuditReader supplies persisted audit data to the console.
type AuditReader interface {
	Sessions() []AuditRecord
	Commands(sessionID string) []CmdRecord
}

// Mux is the console's HTTP handler. Use SetLogger to route the redacted
// action log.
// EventSink receives redacted console operations for the audit log.
type EventSink interface {
	RecordConsoleEvent(event string)
}

type Mux struct {
	store     *relay.Store
	audit     AuditReader
	auth      *authState
	tmpl      *template.Template
	mux       *http.ServeMux
	log       *log.Logger
	eventSink EventSink

	downloadsMu  sync.RWMutex
	downloads    map[string]downloadEntry
	downloadDir  string
	downloadOnce sync.Once
}

// NewMux builds the console routes. Every state-changing or session-listing
// route requires an authenticated console cookie.
func NewMux(st *relay.Store, audit AuditReader, cfg AuthConfig) *Mux {
	m := &Mux{
		store: st,
		audit: audit,
		auth:  newAuthState(cfg),
		tmpl:  template.Must(template.ParseFS(templateFS, "templates/*.tmpl")),
		mux:   http.NewServeMux(),
		log:   log.New(io.Discard, "", 0),
	}
	m.mux.HandleFunc("GET /login", m.handleLoginGet)
	m.mux.HandleFunc("POST /login", m.handleLoginPost)
	m.mux.HandleFunc("GET /console", m.requireAuth(m.handleConsole))
	m.mux.HandleFunc("POST /console/approve", m.requireAuth(m.handleApprove))
	m.mux.HandleFunc("GET /console/audit", m.requireAuth(m.handleAudit))
	return m
}

// SetEventSink wires console operations into the persistent audit log.
func (m *Mux) SetEventSink(sink EventSink) {
	m.eventSink = sink
}

// SetLogger sets the destination of the redacted console action log.
func (m *Mux) SetLogger(l *log.Logger) {
	if l != nil {
		m.log = l
	}
}

// ServeHTTP implements http.Handler. Download paths are checked for
// traversal before ServeMux can redirect them to a cleaned path, so a
// traversal attempt always answers 404.
func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/dl/") && !cleanDownloadPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	m.mux.ServeHTTP(w, r)
}

// cleanDownloadPath rejects dot segments and empty segments under /dl/.
func cleanDownloadPath(path string) bool {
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

// requireAuth redirects browser GETs to the login page and answers
// state-changing requests with 401 when no valid console cookie is present.
func (m *Mux) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !m.auth.authenticated(r) {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			http.Error(w, "未登录", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

type consolePage struct {
	Pending   []*relay.Session
	Active    []*relay.Session
	RemoteURL string
	Error     string
}

type loginPage struct {
	Error string
}

type auditPage struct {
	Records  []AuditRecord
	Commands map[string][]CmdRecord
}

func (m *Mux) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	m.render(w, "login.tmpl", loginPage{})
}

func (m *Mux) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "请求格式错误", http.StatusBadRequest)
		return
	}
	if !verifyPassword(r.PostFormValue("password"), m.auth.passwordHash) {
		m.log.Printf("console: login rejected")
		w.WriteHeader(http.StatusUnauthorized)
		m.render(w, "login.tmpl", loginPage{Error: "口令错误"})
		return
	}
	m.auth.issueCookie(w, r)
	m.log.Printf("console: login accepted")
	if m.eventSink != nil {
		m.eventSink.RecordConsoleEvent("login accepted")
	}
	http.Redirect(w, r, "/console", http.StatusFound)
}

func (m *Mux) handleConsole(w http.ResponseWriter, r *http.Request) {
	m.render(w, "console.tmpl", consolePage{
		Pending: m.store.Pending(),
		Active:  m.store.Active(),
	})
}

func (m *Mux) handleApprove(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "请求格式错误", http.StatusBadRequest)
		return
	}
	id := r.PostFormValue("session_id")
	if id == "" {
		http.Error(w, "缺少 session_id", http.StatusBadRequest)
		return
	}
	remoteURL, err := m.store.Approve(id)
	if err != nil {
		m.log.Printf("console: approve failed for session %s: %v", relay.Fingerprint(id), err)
		switch {
		case errors.Is(err, relay.ErrSessionNotFound):
			http.Error(w, "会话不存在", http.StatusNotFound)
		case errors.Is(err, relay.ErrAlreadyApproved), errors.Is(err, relay.ErrSessionClosed):
			http.Error(w, "会话已批准或已关闭", http.StatusConflict)
		default:
			http.Error(w, "批准失败", http.StatusInternalServerError)
		}
		return
	}
	token := remoteURL[strings.LastIndex(remoteURL, "/")+1:]
	m.log.Printf("console: approved session %s token-fp %s", relay.Fingerprint(id), relay.Fingerprint(token))
	if m.eventSink != nil {
		m.eventSink.RecordConsoleEvent("approve session " + relay.Fingerprint(id))
	}
	m.render(w, "console.tmpl", consolePage{
		Pending:   m.store.Pending(),
		Active:    m.store.Active(),
		RemoteURL: remoteURL,
	})
}

func (m *Mux) handleAudit(w http.ResponseWriter, r *http.Request) {
	data := auditPage{Commands: make(map[string][]CmdRecord)}
	if m.audit != nil {
		data.Records = m.audit.Sessions()
		for _, rec := range data.Records {
			data.Commands[rec.SessionID] = m.audit.Commands(rec.SessionID)
		}
	}
	m.render(w, "audit.tmpl", data)
}

func (m *Mux) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := m.tmpl.ExecuteTemplate(w, name, data); err != nil {
		m.log.Printf("console: render %s failed: %v", name, err)
	}
}
