package host

import (
	"errors"
	"fmt"
	"testing"
)

func TestCloseNoticeMapsKnownReasons(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		prefix string
	}{
		{
			name:   "code expired",
			err:    &RelayCloseError{Reason: "code-expired"},
			prefix: "配对码已过期（有效期 10 分钟），请重新运行本程序获取新配对码。",
		},
		{
			name:   "agent lost",
			err:    &RelayCloseError{Reason: "agent-lost"},
			prefix: "运维端已断开，会话结束。",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CloseNotice(tc.err); got != tc.prefix {
				t.Fatalf("CloseNotice(%v) = %q, want %q", tc.err, got, tc.prefix)
			}
		})
	}
}

func TestCloseNoticeKeepsOtherReasons(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "unknown relay reason keeps the wire text",
			err:  &RelayCloseError{Reason: "ttl"},
			want: "host: relay closed the session: ttl",
		},
		{
			name: "wrapped relay error keeps the wire text",
			err:  fmt.Errorf("host: serve: %w", &RelayCloseError{Reason: "host-lost"}),
			want: "host: serve: host: relay closed the session: host-lost",
		},
		{
			name: "non relay error is unchanged",
			err:  ErrConnClosed,
			want: "host: connection to relay closed",
		},
		{
			name: "nil error yields empty text",
			err:  nil,
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CloseNotice(tc.err); got != tc.want {
				t.Fatalf("CloseNotice(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestRelayCloseErrorErrorTextUnchanged(t *testing.T) {
	err := error(&RelayCloseError{Reason: "code-expired"})
	want := "host: relay closed the session: code-expired"
	if err.Error() != want {
		t.Fatalf("Error() = %q, want %q", err.Error(), want)
	}
	var closed *RelayCloseError
	if !errors.As(err, &closed) {
		t.Fatal("errors.As did not match RelayCloseError")
	}
}
