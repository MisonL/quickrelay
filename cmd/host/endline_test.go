package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MisonL/quickrelay/internal/host"
)

func TestEndLineWording(t *testing.T) {
	expired := "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。"
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"generic", nil, "会话已结束，本程序退出。"},
		{"code expired", &host.RelayCloseError{Reason: "code-expired"}, "配对码已过期，请重新运行本程序获取新配对码。"},
		{"agent lost", &host.RelayCloseError{Reason: "agent-lost"}, "运维端已断开，会话结束。"},
		{"relay ttl", &host.RelayCloseError{Reason: "ttl"}, expired},
		{"local session expiry", host.ErrSessionExpired, expired},
		{"unknown reason keeps prefix", &host.RelayCloseError{Reason: "host-lost"}, "会话已结束：host: relay closed the session: host-lost"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := endLine(tc.err); got != tc.want {
				t.Fatalf("endLine(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestEndLineHasNoDoubleOutcome(t *testing.T) {
	line := endLine(&host.RelayCloseError{Reason: "agent-lost"})
	if line == "会话已结束：运维端已断开，会话结束。" {
		t.Fatalf("known reason still carries the generic prefix: %q", line)
	}
}

// noWait fails the test if the classifier waits for a settled reason.
func noWait(t *testing.T) func(time.Duration) error {
	t.Helper()
	return func(time.Duration) error {
		t.Error("classifyServeEnd waited although it should not")
		return nil
	}
}

var errSessionExpiredLine = "会话已到时限，已自动结束。如需继续，请重新运行本程序获取新配对码。"

// TestClassifyServeEndSessionExpiry covers the TTL path: Serve reports its
// own deadline as a normal end, printed to stdout with exit 0 and no wait.
func TestClassifyServeEndSessionExpiry(t *testing.T) {
	end := classifyServeEnd(nil, host.ErrSessionExpired, noWait(t))
	if end.line != errSessionExpiredLine {
		t.Fatalf("line = %q, want %q", end.line, errSessionExpiredLine)
	}
	if end.stderr || end.code != 0 {
		t.Fatalf("expiry reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
}

// TestClassifyServeEndCtrlC covers the user-interrupt path: the context is
// already cancelled, so the generic line is printed without waiting.
func TestClassifyServeEndCtrlC(t *testing.T) {
	end := classifyServeEnd(context.Canceled, nil, noWait(t))
	if end.line != "会话已结束，本程序退出。" {
		t.Fatalf("line = %q, want the generic line", end.line)
	}
	if end.stderr || end.code != 0 {
		t.Fatalf("Ctrl-C reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
}

// TestClassifyServeEndWaitsForRelayReason keeps the agent-lost path: Serve
// returns nil before the read loop stores the reason, so the classifier waits
// and renders the relay close as a complete sentence.
func TestClassifyServeEndWaitsForRelayReason(t *testing.T) {
	waited := false
	settled := func(timeout time.Duration) error {
		waited = true
		if timeout != closeNoticeWait {
			t.Fatalf("wait timeout = %v, want %v", timeout, closeNoticeWait)
		}
		return &host.RelayCloseError{Reason: "agent-lost"}
	}
	end := classifyServeEnd(nil, nil, settled)
	if !waited {
		t.Fatal("classifier did not wait for the settled reason")
	}
	if end.line != "运维端已断开，会话结束。" {
		t.Fatalf("line = %q", end.line)
	}
}

// TestClassifyServeEndFailuresStayOnStderr keeps the hard-error path: a
// failure while the user is still connected prints the diagnostic and exits 1.
func TestClassifyServeEndFailuresStayOnStderr(t *testing.T) {
	end := classifyServeEnd(nil, errors.New("host: ssh handshake: broken"), noWait(t))
	if !end.stderr || end.code != 1 {
		t.Fatalf("failure reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
	if end.line != "host: host: ssh handshake: broken" {
		t.Fatalf("line = %q, want the diagnostic with the host prefix", end.line)
	}
}
