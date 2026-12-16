package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	if !strings.Contains(stderr.String(), "agent: invalid remote link") {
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
	if got := agentError(errors.New("agent: invalid remote link")); got != "agent: invalid remote link" {
		t.Fatalf("agentError(prefixed) = %q", got)
	}
}
