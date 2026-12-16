package clientip

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIPUsesRightmostForwardedHop(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 198.51.100.9")
	if got := ClientIP(req, "X-Forwarded-For"); got != "198.51.100.9" {
		t.Fatalf("ClientIP = %q, want the rightmost (edge-written) hop", got)
	}
	if got := ClientIP(req, ""); got != "127.0.0.1" {
		t.Fatalf("ClientIP without a trusted header = %q, want RemoteAddr host", got)
	}
}

func TestClientIPFallsBackToRemoteAddr(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[2001:db8::1]:443"
	req.Header.Set("X-Forwarded-For", "   ")
	if got := ClientIP(req, "X-Forwarded-For"); got != "2001:db8::1" {
		t.Fatalf("ClientIP = %q, want IPv6 RemoteAddr host", got)
	}
	req.RemoteAddr = "192.0.2.7"
	if got := ClientIP(req, ""); got != "192.0.2.7" {
		t.Fatalf("ClientIP without port = %q, want RemoteAddr unchanged", got)
	}
}

// TestEmptyTrustedHeaderDisablesForwarding pins the "empty means disabled"
// contract: an explicitly empty trusted-header setting (for example a compose
// variable set to "") must let a client-supplied X-Forwarded-For be ignored.
func TestEmptyTrustedHeaderDisablesForwarding(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	if got := ClientIP(req, ""); got != "127.0.0.1" {
		t.Fatalf("ClientIP with an empty trusted header = %q, want RemoteAddr (forwarded value must be ignored)", got)
	}
}
