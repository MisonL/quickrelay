package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/agent"
	"github.com/MisonL/quickrelay/internal/host"
	"github.com/MisonL/quickrelay/internal/relay"
)

type stubAudit struct{}

func (stubAudit) RecordCommandStart(string, json.RawMessage) error  { return nil }
func (stubAudit) RecordCommandResult(string, json.RawMessage) error { return nil }
func (stubAudit) RecordCommandUnknown(string, uint64) error         { return nil }
func (stubAudit) RecordFileStart(string, json.RawMessage) error     { return nil }
func (stubAudit) RecordFileResult(string, json.RawMessage) error    { return nil }
func (stubAudit) RecordFileUnknown(string, uint64) error            { return nil }

func startRelayStub(t *testing.T) (*httptest.Server, *relay.Store) {
	t.Helper()
	st := relay.NewStore(relay.Config{
		SessionTTL:    time.Minute,
		TokenTTL:      time.Minute,
		RegisterBurst: 100,
		MaxPending:    100,
	})
	mux := relay.NewHandler(st, stubAudit{})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		srv.Close()
		st.Stop()
	})
	return srv, st
}

func TestInvalidLinkHasSingleAgentPrefix(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", "https://relay.example.test/not-a-link"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if strings.Contains(stderr.String(), "agent: agent:") {
		t.Fatalf("stderr repeats the agent prefix: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "agent: 远程链接无效") {
		t.Fatalf("stderr missing the diagnostic: %q", stderr.String())
	}
}

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		in   string
		want int
	}{
		{name: "no args", args: nil, want: 2},
		{name: "unknown subcommand", args: []string{"bogus"}, want: 2},
		{name: "connect without link", args: []string{"connect"}, want: 2},
		{name: "invalid link", args: []string{"connect", "https://relay.example.test/not-a-link"}, want: 2},
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "help subcommand", args: []string{"help"}, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			got := run(tc.args, strings.NewReader(tc.in), &out, &errOut)
			if got != tc.want {
				t.Fatalf("run(%v) = %d, want %d (stderr=%q)", tc.args, got, tc.want, errOut.String())
			}
		})
	}
}

func TestConnectRejectedTokenExitsTwo(t *testing.T) {
	srv, _ := startRelayStub(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", srv.URL + "/#token=unknown-token"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2 (stderr_len=%d)", code, stderr.Len())
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("injected stdin failure") }

func TestSessionErrorExitsOne(t *testing.T) {
	srv, st := startRelayStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()

	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", srv.URL + "/#token=" + token}, failingReader{}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr_len=%d)", code, stderr.Len())
	}
	if !strings.Contains(stderr.String(), "injected stdin failure") {
		t.Fatalf("session error path not reached (stderr_len=%d)", stderr.Len())
	}
}

// TestTerminatedSessionExitsZero pins the exit half of the SIGTERM contract: a
// session that ended by termination is a normal end - exit 0, no error line. It
// shares run()'s branch with the session-error case above (exit 1, one stderr
// line), and that branch is the whole difference between SIGTERM ending quietly
// and every terminated session printing "agent: …" and exiting 1; no other test
// drives run() through it. agentRunSession is a seam in main.go, so the stub
// keeps the real connect chain (relay stub, approved token, serving host) in
// play and the assertion covers run()'s mapping, not a fake session.
func TestTerminatedSessionExitsZero(t *testing.T) {
	old := agentRunSession
	agentRunSession = func(*agent.Session, io.Reader, io.Writer) error { return agent.ErrTerminated }
	t.Cleanup(func() { agentRunSession = old })

	srv, st := startRelayStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()

	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", srv.URL + "/#token=" + token}, &bytes.Buffer{}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr_len=%d)", code, stderr.Len())
	}
	if stderr.Len() != 0 {
		t.Fatalf("terminated session wrote a failure line, want none (stderr_len=%d)", stderr.Len())
	}
}

// TestConnectRejectedTokenShowsNextStep covers P2-3's agent side: a refused
// link prints a Chinese next-step hint and no doubled "agent: agent:" prefix.
func TestConnectRejectedTokenShowsNextStep(t *testing.T) {
	srv, _ := startRelayStub(t)
	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", srv.URL + "/#token=unknown-token"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	msg := stderr.String()
	if strings.Contains(msg, "agent: agent:") {
		t.Fatalf("doubled prefix in %q", msg)
	}
	if !strings.Contains(msg, "链接无效") {
		t.Fatalf("refused link lacks a Chinese next-step hint: %q", msg)
	}
}

// TestAgentErrorMessageAddsPrefixOnce pins the prefix helper.
func TestAgentErrorMessageAddsPrefixOnce(t *testing.T) {
	if got := agentError(errors.New("boom")); got != "agent: boom" {
		t.Fatalf("agentError(boom) = %q", got)
	}
	if got := agentError(errors.New("agent: 远程链接无效")); got != "agent: 远程链接无效" {
		t.Fatalf("agentError(prefixed) = %q", got)
	}
}

// TestParseConnectArgs pins the connect argument parser: --fresh is accepted
// before or after the link, duplicate --fresh is idempotent, "--" ends flag
// parsing, and extra positional arguments are an error instead of silently
// ignored.
func TestParseConnectArgs(t *testing.T) {
	const link = "https://relay.example.test/#token=synthetic"
	cases := []struct {
		name       string
		args       []string
		wantLink   string
		wantFresh  bool
		wantErr    error
		wantAnyErr bool
	}{
		{name: "link only", args: []string{link}, wantLink: link},
		{name: "fresh before link", args: []string{"--fresh", link}, wantLink: link, wantFresh: true},
		{name: "fresh after link", args: []string{link, "--fresh"}, wantLink: link, wantFresh: true},
		{name: "duplicate fresh", args: []string{"--fresh", link, "--fresh"}, wantLink: link, wantFresh: true},
		{name: "fresh false after link", args: []string{link, "--fresh=false"}, wantLink: link},
		{name: "fresh then dash dash", args: []string{"--fresh", "--", link}, wantLink: link, wantFresh: true},
		{name: "dash dash then link", args: []string{"--", link}, wantLink: link},
		{name: "dash dash then fresh is positional", args: []string{"--", link, "--fresh"}, wantErr: errExtraArgs},
		{name: "extra positional", args: []string{link, "extra"}, wantErr: errExtraArgs},
		{name: "missing link", args: nil, wantErr: errMissingLink},
		{name: "empty link argument", args: []string{""}, wantErr: errMissingLink},
		{name: "whitespace link argument", args: []string{"   "}, wantErr: errMissingLink},
		{name: "unknown flag", args: []string{"--bogus", link}, wantAnyErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("connect", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fresh := fs.Bool("fresh", false, "")
			gotLink, err := parseConnectArgs(fs, tc.args)
			if tc.wantAnyErr {
				if err == nil {
					t.Fatalf("parseConnectArgs(%v) accepted an unknown flag", tc.args)
				}
				return
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("parseConnectArgs(%v) err = %v, want %v", tc.args, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseConnectArgs(%v) err = %v", tc.args, err)
			}
			if gotLink != tc.wantLink {
				t.Fatalf("parseConnectArgs(%v) link = %q, want %q", tc.args, gotLink, tc.wantLink)
			}
			if *fresh != tc.wantFresh {
				t.Fatalf("parseConnectArgs(%v) fresh = %v, want %v", tc.args, *fresh, tc.wantFresh)
			}
		})
	}
}

// TestConnectFreshAfterLinkSetsSessionFresh is the end-to-end half of the
// P2 fix: `agent connect <link> --fresh` must apply --fresh to the session
// (before the fix the flag was dropped as a stray positional argument).
func TestConnectFreshAfterLinkSetsSessionFresh(t *testing.T) {
	srv, st := startRelayStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	hostConn, err := host.Connect(ctx, host.Config{ServerURL: srv.URL, WakeBudget: 3 * time.Second})
	if err != nil {
		t.Fatalf("host.Connect: %v", err)
	}
	t.Cleanup(hostConn.Close)
	sess, _ := st.Get(hostConn.SessionID())
	token, err := st.Approve(hostConn.SessionID(), sess.Code)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	go func() {
		_ = host.Serve(ctx, hostConn, host.Options{SFTP: host.SFTPSubsystem, AuditTimeout: 2 * time.Second})
	}()

	gotFresh := false
	prev := agentRunSession
	agentRunSession = func(s *agent.Session, _ io.Reader, _ io.Writer) error {
		gotFresh = s.Fresh
		return nil
	}
	t.Cleanup(func() { agentRunSession = prev })

	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", srv.URL + "/#token=" + token, "--fresh"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr_len=%d)", code, stderr.Len())
	}
	if !gotFresh {
		t.Fatal("--fresh after the link was not applied to the session")
	}
}

// TestConnectRejectsExtraArguments covers the other half of the P2 fix: a
// second positional argument is rejected with exit code 2 instead of being
// ignored, and the diagnostic does not echo the argument (which may carry a
// one-time link).
func TestConnectRejectsExtraArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", "https://relay.example.test/#token=synthetic", "extra"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "多余的参数") {
		t.Fatalf("stderr lacks the extra-argument diagnostic: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "synthetic") {
		t.Fatal("error echoed the link argument")
	}
}

// TestConnectFlagParseErrorDoesNotEchoValue covers P3: a malformed flag such
// as --fresh=<link> must not echo the argument value (which can carry the
// one-time token) to stderr; only a generic parse error and usage are shown.
func TestConnectFlagParseErrorDoesNotEchoValue(t *testing.T) {
	const secret = "SYNTHETICTOKENVALUE"
	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", "--fresh=https://relay.example.test/#token=" + secret}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if strings.Contains(stderr.String(), secret) {
		t.Fatal("flag parse error echoed the argument value")
	}
	if !strings.Contains(stderr.String(), "参数解析失败") {
		t.Fatalf("stderr lacks the generic parse diagnostic: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "用法: agent connect") {
		t.Fatalf("stderr lacks usage after a parse error: %q", stderr.String())
	}
}

// TestConnectHelpPrintsUsage pins that `connect -h/--help` still prints usage
// after the flag set output was silenced, that the usage explains --fresh (the
// flag package's own defaults are no longer printed), and that help never
// echoes the link argument.
func TestConnectHelpPrintsUsage(t *testing.T) {
	const secret = "SYNTHETICTOKENVALUE"
	for _, help := range []string{"-h", "--help"} {
		t.Run(help, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			link := "https://relay.example.test/#token=" + secret
			code := run([]string{"connect", help, link}, strings.NewReader(""), &stdout, &stderr)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			out := stderr.String()
			for _, want := range []string{"用法: agent connect", "--fresh", "所有 exec 使用一次性进程", "持久 shell", "push <本地> <远程> [--force]", "pull <远程> <本地> [--force]"} {
				if !strings.Contains(out, want) {
					t.Fatalf("connect %s usage missing %q: %q", help, want, out)
				}
			}
			if strings.Contains(out, secret) || strings.Contains(out, "relay.example.test") {
				t.Fatalf("connect %s echoed the link argument: %q", help, out)
			}
		})
	}
}

// TestConnectEmptyLinkReportsMissing covers P3: an empty positional argument
// is reported as a missing remote link with usage, not as an invalid-link
// error.
func TestConnectEmptyLinkReportsMissing(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"connect", ""}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "agent: 缺少远程链接") {
		t.Fatalf("stderr lacks the missing-link diagnostic: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "远程链接无效") {
		t.Fatalf("empty link fell through to the invalid-link error: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "用法: agent connect") {
		t.Fatalf("stderr lacks usage after a missing link: %q", stderr.String())
	}
}
