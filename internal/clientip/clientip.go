// Package clientip resolves the HTTP request source address used for rate
// limiting and handshake budgets.
package clientip

import (
	"net"
	"net/http"
	"strings"
)

// ClientIP returns the source address for r. Forwarded headers only count
// when a trusted proxy header is explicitly configured. The single trusted
// edge writes the rightmost comma-separated hop, so client-supplied leading
// values never become the rate-limit key. Without a usable header it falls
// back to the host part of r.RemoteAddr.
func ClientIP(r *http.Request, trustedHeader string) string {
	if trustedHeader != "" {
		if v := r.Header.Get(trustedHeader); v != "" {
			if idx := strings.LastIndexByte(v, ','); idx >= 0 {
				v = v[idx+1:]
			}
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
