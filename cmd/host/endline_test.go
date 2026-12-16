package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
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
		{"agent quit", &host.RelayCloseError{Reason: "agent-quit"}, "运维端已结束会话。"},
		{"host lost", &host.RelayCloseError{Reason: "host-lost"}, "用户端已断开，会话结束。"},
		{"relay ttl", &host.RelayCloseError{Reason: "ttl"}, expired},
		{"stream backpressure", &host.RelayCloseError{Reason: "stream-backpressure"}, "输出量超过安全上限，会话已结束。请缩小输出范围（例如分页查看、用 grep 过滤或重定向到文件）后重新运行本程序。"},
		{"local session expiry", host.ErrSessionExpired, expired},
		{"unknown reason keeps prefix", &host.RelayCloseError{Reason: "some-unknown-reason"}, "会话已结束：host: relay closed the session: some-unknown-reason"},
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

// TestClassifyServeEndRelayTTL covers the approved-but-not-connected path:
// the relay reports its own "ttl" reason instead of the local deadline, and
// the report must match the connected case (stdout, exit 0).
func TestClassifyServeEndRelayTTL(t *testing.T) {
	end := classifyServeEnd(nil, &host.RelayCloseError{Reason: "ttl"}, noWait(t))
	if end.line != errSessionExpiredLine {
		t.Fatalf("line = %q, want %q", end.line, errSessionExpiredLine)
	}
	if end.stderr || end.code != 0 {
		t.Fatalf("relay ttl reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
}

// TestClassifyServeEndAgentQuit covers an orderly operator exit: the agent
// sends bye, the relay closes with agent-quit, Serve returns nil and the
// reason comes from the settle window. The host must print a Chinese line on
// stdout with exit code 0 instead of the relay's wire text.
func TestClassifyServeEndAgentQuit(t *testing.T) {
	settled := func(timeout time.Duration) error {
		return &host.RelayCloseError{Reason: "agent-quit"}
	}
	end := classifyServeEnd(nil, nil, settled)
	if end.line != "运维端已结束会话。" {
		t.Fatalf("line = %q", end.line)
	}
	if end.stderr || end.code != 0 {
		t.Fatalf("agent quit reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
}

// TestClassifyServeEndCodeExpiryIsNormalEnd covers P2-4: an expired pairing
// code is the same normal end as the session TTL (stdout, exit 0), not a
// failure, since both mean "time ran out, run the program again".
func TestClassifyServeEndCodeExpiryIsNormalEnd(t *testing.T) {
	end := classifyServeEnd(nil, &host.RelayCloseError{Reason: "code-expired"}, noWait(t))
	if end.stderr || end.code != 0 {
		t.Fatalf("code expiry reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
	if end.line != "配对码已过期，请重新运行本程序获取新配对码。" {
		t.Fatalf("line = %q", end.line)
	}
}

// TestClassifyServeEndRelayShutdownIsNormalEnd covers P2-6: a relay restart or
// upgrade that closes the session reads as a normal end on stdout/0, the same
// whether the session was pending or active.
func TestClassifyServeEndRelayShutdownIsNormalEnd(t *testing.T) {
	end := classifyServeEnd(nil, &host.RelayCloseError{Reason: "relay-shutdown"}, noWait(t))
	if end.stderr || end.code != 0 {
		t.Fatalf("relay-shutdown reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
	if end.line != "服务端已关闭会话（重启或升级），请重新运行本程序获取新配对码。" {
		t.Fatalf("line = %q", end.line)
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

// TestClassifyServeEndSignalDuringWait covers a signal that lands inside the
// settle window: the read loop stores context.Canceled, and the report must
// stay on the generic line instead of echoing the English error.
func TestClassifyServeEndSignalDuringWait(t *testing.T) {
	settled := func(time.Duration) error { return context.Canceled }
	end := classifyServeEnd(nil, nil, settled)
	if end.line != "会话已结束，本程序退出。" {
		t.Fatalf("line = %q, want the generic line", end.line)
	}
	if end.stderr || end.code != 0 {
		t.Fatalf("signal reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
}

// TestClassifyServeEndFailuresStayOnStderr keeps the hard-error path: a
// failure while the user is still connected prints one "host: " prefix and
// exits 1.
func TestClassifyServeEndFailuresStayOnStderr(t *testing.T) {
	end := classifyServeEnd(nil, errors.New("host: ssh handshake: broken"), noWait(t))
	if !end.stderr || end.code != 1 {
		t.Fatalf("failure reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
	if end.line != "host: ssh handshake: broken" {
		t.Fatalf("line = %q, want a single host prefix", end.line)
	}
}

// TestClassifyServeEndAddsPrefixToForeignErrors keeps the prefix for errors
// that do not carry one yet, so the diagnostic still names the program.
func TestClassifyServeEndAddsPrefixToForeignErrors(t *testing.T) {
	end := classifyServeEnd(nil, errors.New("injected connect failure"), noWait(t))
	if end.line != "host: injected connect failure" {
		t.Fatalf("line = %q", end.line)
	}
	if !end.stderr || end.code != 1 {
		t.Fatalf("failure reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
}

// TestClassifyServeEndHandshakeAborted covers the agent closing between token
// use and the SSH handshake: Serve now reports the session end, so main must
// print the Chinese line on stdout and exit 0 instead of a handshake failure.
func TestClassifyServeEndHandshakeAborted(t *testing.T) {
	aborted := fmt.Errorf("%w: %w", host.ErrHandshakeEnded, &host.RelayCloseError{Reason: "agent-lost"})
	end := classifyServeEnd(nil, aborted, noWait(t))
	if end.line != "运维端已断开，会话结束。" {
		t.Fatalf("line = %q", end.line)
	}
	if end.stderr || end.code != 0 {
		t.Fatalf("aborted handshake reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
}

// TestClassifyServeEndHandshakeFailureStaysFailure keeps the hard path: a
// protocol or key failure during the handshake remains stderr/exit 1.
func TestClassifyServeEndHandshakeFailureStaysFailure(t *testing.T) {
	end := classifyServeEnd(nil, errors.New("host: ssh handshake: ssh: overflow reading version string"), noWait(t))
	if !end.stderr || end.code != 1 {
		t.Fatalf("handshake failure reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
}

// TestClassifyServeEndReadFailedIsConnectionFailure pins the exit-code policy:
// a read-failed close is a connection failure, so it prints on stderr with
// exit 1 and a Chinese next-step hint, not a normal stdout end.
func TestClassifyServeEndReadFailedIsConnectionFailure(t *testing.T) {
	end := classifyServeEnd(nil, &host.RelayCloseError{Reason: "read-failed"}, noWait(t))
	if !end.stderr || end.code != 1 {
		t.Fatalf("read-failed reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
	if !strings.Contains(end.line, "检查网络") {
		t.Fatalf("read-failed line lacks a next-step hint: %q", end.line)
	}
}

// TestClassifyServeEndHeartbeatTimeoutIsConnectionFailure pins the same policy
// for a heartbeat timeout.
func TestClassifyServeEndHeartbeatTimeoutIsConnectionFailure(t *testing.T) {
	end := classifyServeEnd(nil, &host.RelayCloseError{Reason: "heartbeat-timeout"}, noWait(t))
	if !end.stderr || end.code != 1 {
		t.Fatalf("heartbeat-timeout reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
}

// TestClassifyServeEndStreamBackpressureIsNormalEnd keeps the protective
// teardown on stdout/exit 0 even though it is server-side.
func TestClassifyServeEndStreamBackpressureIsNormalEnd(t *testing.T) {
	end := classifyServeEnd(nil, &host.RelayCloseError{Reason: "stream-backpressure"}, noWait(t))
	if end.stderr || end.code != 0 {
		t.Fatalf("stream-backpressure reported as stderr=%v code=%d, want stdout/0", end.stderr, end.code)
	}
	if !strings.Contains(end.line, "输出量超过安全上限") {
		t.Fatalf("stream-backpressure line = %q", end.line)
	}
}

// settledReason returns a settle callback that yields reason after the bounded
// wait, matching the read loop storing the close reason just after Serve
// returns nil.
func settledReason(reason error) func(time.Duration) error {
	return func(time.Duration) error { return reason }
}

// TestClassifyServeEndSettledReadFailedIsConnectionFailure pins the settled
// path: the relay sends FrameClose{read-failed} and closes the stream, so
// Serve returns nil and the reason arrives through settled(). It is a
// connection failure, not a normal end.
func TestClassifyServeEndSettledReadFailedIsConnectionFailure(t *testing.T) {
	end := classifyServeEnd(nil, nil, settledReason(&host.RelayCloseError{Reason: "read-failed"}))
	if !end.stderr || end.code != 1 {
		t.Fatalf("settled read-failed reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
	if !strings.Contains(end.line, "检查网络") {
		t.Fatalf("settled read-failed line lacks a next-step hint: %q", end.line)
	}
}

// TestClassifyServeEndSettledHeartbeatTimeoutIsConnectionFailure is the same
// contract for a heartbeat timeout arriving through settled().
func TestClassifyServeEndSettledHeartbeatTimeoutIsConnectionFailure(t *testing.T) {
	end := classifyServeEnd(nil, nil, settledReason(&host.RelayCloseError{Reason: "heartbeat-timeout"}))
	if !end.stderr || end.code != 1 {
		t.Fatalf("settled heartbeat-timeout reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
	if !strings.Contains(end.line, "心跳超时") {
		t.Fatalf("settled heartbeat-timeout line lacks the reason: %q", end.line)
	}
}

// TestClassifyServeEndSettledConnectionLostIsFailure covers a transport drop
// with no close frame: the read loop stores "host: relay connection lost: …"
// and Serve returns nil. It stays a failure with a single host prefix.
func TestClassifyServeEndSettledConnectionLostIsFailure(t *testing.T) {
	lost := errors.New("host: relay connection lost: websocket: close 1006 (abnormal closure)")
	end := classifyServeEnd(nil, nil, settledReason(lost))
	if !end.stderr || end.code != 1 {
		t.Fatalf("settled connection loss reported as stderr=%v code=%d, want stderr/1", end.stderr, end.code)
	}
	if end.line != lost.Error() {
		t.Fatalf("settled connection loss line = %q, want %q", end.line, lost.Error())
	}
}

// TestClassifyServeEndSettledNormalReasonsStayStdout keeps the normal-end
// reasons on stdout/0 through the same settled path.
func TestClassifyServeEndSettledNormalReasonsStayStdout(t *testing.T) {
	cases := []string{"agent-quit", "agent-lost", "host-lost", "ttl", "code-expired", "relay-shutdown", "stream-backpressure", "control-overflow", "control-send-overflow"}
	for _, reason := range cases {
		t.Run(reason, func(t *testing.T) {
			end := classifyServeEnd(nil, nil, settledReason(&host.RelayCloseError{Reason: reason}))
			if end.stderr || end.code != 0 {
				t.Fatalf("settled %s reported as stderr=%v code=%d, want stdout/0", reason, end.stderr, end.code)
			}
		})
	}
}
