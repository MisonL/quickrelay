package main

import (
	"testing"

	"github.com/MisonL/quickrelay/internal/host"
)

func TestEndLineWording(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"generic", nil, "会话已结束，本程序退出。"},
		{"code expired", &host.RelayCloseError{Reason: "code-expired"}, "配对码已过期，请重新运行本程序获取新配对码。"},
		{"agent lost", &host.RelayCloseError{Reason: "agent-lost"}, "运维端已断开，会话结束。"},
		{"unknown reason keeps prefix", &host.RelayCloseError{Reason: "ttl"}, "会话已结束：host: relay closed the session: ttl"},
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
