// Package serverurl validates a relay server URL with the parser the host
// actually dials with (net/url), so a release gate that accepts a value and
// the host that has to use it cannot disagree.
//
// net/url.Parse alone is not enough: it accepts userinfo, port 0 and port
// 65536, a host that is only a colon, and spaces in the path, all of which
// produce a host binary that can never reach the relay. This package adds
// exactly those checks and nothing else, and is shared by internal/host and by
// cmd/checkurl (which the release workflow runs before baking the value).
package serverurl

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// ReleaseSchemes returns the schemes a baked server URL may use. It hands out
// a fresh slice on every call, so a caller cannot rewrite the release-gate
// policy in place by mutating a shared package variable. The host also dials
// ws/wss, so it passes its own list to Parse.
func ReleaseSchemes() []string {
	return []string{"http", "https"}
}

// Parse validates raw as a server URL for one of the given schemes (default
// http/https) and returns the parsed URL. Every rejection is a value that
// would otherwise be baked into a release build and only fail at the first
// connection attempt.
func Parse(raw string, schemes ...string) (*url.URL, error) {
	if len(schemes) == 0 {
		schemes = ReleaseSchemes()
	}
	if raw == "" {
		return nil, errors.New("server URL is empty")
	}
	// net/url tolerates whitespace and control characters outside the
	// authority; both would be baked into the binary and then fail (or, worse,
	// silently point at another host), so reject them here.
	for _, r := range raw {
		if unicode.IsSpace(r) {
			return nil, fmt.Errorf("server URL contains whitespace (U+%04X)", r)
		}
		if unicode.IsControl(r) {
			return nil, fmt.Errorf("server URL contains a control character (U+%04X)", r)
		}
	}
	if strings.ContainsRune(raw, '\\') {
		return nil, errors.New(`server URL contains a backslash`)
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Unwrap so the message says what is wrong instead of repeating the
		// whole (already rejected) URL.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, fmt.Errorf("server URL is not parseable: %v", urlErr.Err)
		}
		return nil, fmt.Errorf("server URL is not parseable: %w", err)
	}
	if !slicesContains(schemes, u.Scheme) {
		return nil, fmt.Errorf("unsupported server URL scheme %q (want %s)", u.Scheme, strings.Join(schemes, " or "))
	}
	if u.Host == "" {
		return nil, errors.New("server URL has no host")
	}
	if u.User != nil {
		return nil, errors.New("server URL must not carry credentials (userinfo)")
	}
	if strings.ContainsRune(u.Host, '@') {
		return nil, errors.New("server URL host must not contain @")
	}
	if u.Hostname() == "" {
		return nil, errors.New("server URL has an empty hostname")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("server URL host %q ends in a colon with no port", u.Host)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("server URL port %q is outside 1-65535", port)
		}
	}
	// url.Parse checks escapes in the path and fragment but leaves the query
	// raw; a bad percent escape there would only surface when the query is
	// read. Check the escapes only: url.ParseQuery parses form key/value pairs
	// and rejects unencoded semicolons since Go 1.17, but a semicolon is legal
	// in a URL query and the host passes it through to the dial request
	// unchanged. QueryUnescape's result is discarded; RawQuery stays verbatim.
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, fmt.Errorf("server URL query has an invalid percent escape: %v", err)
	}
	return u, nil
}

func slicesContains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
