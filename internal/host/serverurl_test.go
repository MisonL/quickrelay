package host

import (
	"strings"
	"testing"
)

// TestWSEndpointUsesSharedServerURLValidation pins that the host dials only
// addresses the release gate would bake: the check runs through
// internal/serverurl (net/url plus the host's own rules), so a value that
// net/url rejects or that carries userinfo, an out-of-range port or a
// whitespace/control character fails at connect time with a clear reason.
func TestWSEndpointUsesSharedServerURLValidation(t *testing.T) {
	for _, tc := range []struct {
		server string
		want   string
	}{
		{"https://user:pass@relay.example.test", "credentials"},
		{"https://relay.example.test:65536", "1-65535"},
		{"https://relay.example.test/x y", "whitespace"},
		{"https://relay.example.test\x01", "control character"},
		{`https://relay.example.test\bad`, "backslash"},
		{"https://relay.example.test/%zz", "URL escape"},
		{"https://例え.jp", "ASCII"},
		{"https://relay.example.test/\u200Bp", "format character"},
	} {
		end, err := wsEndpoint(tc.server, "/ws/host")
		if err == nil {
			t.Errorf("wsEndpoint(%q) = %q, want an error mentioning %q", tc.server, end, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("wsEndpoint(%q) error = %q, want it to mention %q", tc.server, err, tc.want)
		}
		if strings.Contains(err.Error(), "user:pass") {
			t.Errorf("wsEndpoint(%q) error echoes credentials: %v", tc.server, err)
		}
	}
}

func TestWSEndpointAcceptsUsableServerURLs(t *testing.T) {
	for _, tc := range []struct {
		server, want string
	}{
		{"https://relay.example.test", "wss://relay.example.test/ws/host"},
		{"http://127.0.0.1:8080/", "ws://127.0.0.1:8080/ws/host"},
		{"https://relay.example.test:8443/base", "wss://relay.example.test:8443/base/ws/host"},
		{"https://[::1]:8443/path", "wss://[::1]:8443/path/ws/host"},
		{"wss://relay.example.test", "wss://relay.example.test/ws/host"},
		{"HTTPS://relay.example.test", "wss://relay.example.test/ws/host"},
		// The query keeps its unencoded semicolon, exactly as net/url parsed it.
		{"https://relay.example.test/base?x=a;b", "wss://relay.example.test/base/ws/host?x=a;b"},
		{"http://127.0.0.1:8080/base?a=1;b=2&c=3", "ws://127.0.0.1:8080/base/ws/host?a=1;b=2&c=3"},
		{"https://xn--r8jz45g.jp", "wss://xn--r8jz45g.jp/ws/host"},
	} {
		end, err := wsEndpoint(tc.server, "/ws/host")
		if err != nil {
			t.Errorf("wsEndpoint(%q) = %v, want %q", tc.server, err, tc.want)
			continue
		}
		if end != tc.want {
			t.Errorf("wsEndpoint(%q) = %q, want %q", tc.server, end, tc.want)
		}
	}
}
