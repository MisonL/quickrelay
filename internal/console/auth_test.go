package console

import "testing"

// TestSecureCookieForNormalizesExternalURL pins the URL handling behind the
// Secure attribute: whitespace and scheme case must not change the decision,
// an explicit http scheme disables Secure, and anything unknown stays secure
// (fail-safe; cmd/server rejects those schemes at startup anyway).
func TestSecureCookieForNormalizesExternalURL(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"https://relay.example.com", true},
		{"HTTPS://Relay.Example.com", true},
		{"  https://relay.example.com  ", true},
		{"http://192.0.2.10:8080", false},
		{"HTTP://192.0.2.10:8080", false},
		{"  http://relay.internal  ", false},
		{"ftp://relay.example.com", true},
		{"relay.example.com", true},
		{"", true},
		{"%", true},
	}
	for _, tc := range cases {
		if got := secureCookieFor(tc.in); got != tc.want {
			t.Errorf("secureCookieFor(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
