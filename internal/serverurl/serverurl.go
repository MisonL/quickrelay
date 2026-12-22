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
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/MisonL/quickrelay/internal/msg"
)

// ReleaseSchemes returns the schemes a baked server URL may use. It hands out
// a fresh slice on every call, so a caller cannot rewrite the release-gate
// policy in place by mutating a shared package variable. The host also dials
// ws/wss, so it passes its own list to Parse.
func ReleaseSchemes() []string {
	return []string{"http", "https"}
}

// maxServerURLLength bounds the raw server URL. A baked base URL is a short
// address; anything longer is a misconfiguration or abuse that would be
// copied into every remote link and dial request.
const maxServerURLLength = 2048

// Parse validates raw as a server URL for one of the given schemes (default
// http/https) and returns the parsed URL. Every rejection is a value that
// would otherwise be baked into a release build and only fail at the first
// connection attempt.
func Parse(raw string, schemes ...string) (*url.URL, error) {
	if len(schemes) == 0 {
		schemes = ReleaseSchemes()
	}
	if raw == "" {
		return nil, msg.ServerURLEmpty()
	}
	if len(raw) > maxServerURLLength {
		return nil, msg.ServerURLTooLong(maxServerURLLength)
	}
	// net/url tolerates whitespace and control characters outside the
	// authority; both would be baked into the binary and then fail (or, worse,
	// silently point at another host), so reject them here.
	for _, r := range raw {
		if unicode.IsSpace(r) {
			return nil, msg.ServerURLWhitespace(r)
		}
		if unicode.IsControl(r) {
			return nil, msg.ServerURLControl(r)
		}
		// Format characters (Cf) are neither space nor control: a zero-width
		// space or BOM is invisible in the value yet becomes part of the host
		// or path that gets dialed.
		if unicode.Is(unicode.Cf, r) {
			return nil, msg.ServerURLFormatChar(r)
		}
	}
	if strings.ContainsRune(raw, '\\') {
		return nil, msg.ServerURLBackslash()
	}
	u, err := url.Parse(raw)
	if err != nil {
		// Unwrap so the message says what is wrong instead of repeating the
		// whole (already rejected) URL. net/url's own text echoes the offending
		// fragment (a port token such as ":password", the bad escape), which can
		// be a piece of a credential pasted into the value, so it is reduced to
		// a fixed category first.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, msg.ServerURLUnparseable(safeURLError(urlErr.Err))
		}
		return nil, msg.ServerURLUnparseable(msg.URLMalformedCategory())
	}
	if !slicesContains(schemes, u.Scheme) {
		// The scheme is not echoed: a pasted token like
		// "ghpSECRET://host" would otherwise be copied into CI logs.
		return nil, msg.ServerURLBadScheme(strings.Join(schemes, "、"))
	}
	if u.Host == "" {
		return nil, msg.ServerURLNoHost()
	}
	if u.User != nil {
		return nil, msg.ServerURLUserinfo()
	}
	if strings.ContainsRune(u.Host, '@') {
		return nil, msg.ServerURLHostHasAt()
	}
	if u.Hostname() == "" {
		return nil, msg.ServerURLEmptyHostname()
	}
	// An internationalized hostname would pass url.Parse but host's u.String()
	// percent-encodes it (https://例え.jp -> https://%E4%BE%8B%E3%81%88.jp),
	// which no resolver can dial: a value the gate accepted could never
	// connect. Require the ASCII form; punycode (xn--...) names are ASCII and
	// pass.
	if !isASCIIHost(u.Hostname()) {
		return nil, msg.ServerURLNonASCIIHost()
	}
	if strings.HasSuffix(u.Host, ":") {
		// The host is not echoed: a colon-suffixed value can be a pasted
		// "token:" fragment.
		return nil, msg.ServerURLDanglingColon()
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, msg.ServerURLBadPort(port)
		}
	}
	// url.Parse checks escapes in the path and fragment but leaves the query
	// raw; a bad percent escape there would only surface when the query is
	// read. Check the escapes only: url.ParseQuery parses form key/value pairs
	// and rejects unencoded semicolons since Go 1.17, but a semicolon is legal
	// in a URL query and the host passes it through to the dial request
	// unchanged. QueryUnescape's result is discarded; RawQuery stays verbatim.
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, msg.ServerURLQueryEscape(err)
	}
	return u, nil
}

// safeURLError reduces a net/url parse failure to a fixed category so the
// error text never echoes the raw value or a fragment of it. Known net/url
// shapes map to a readable category; anything unrecognized collapses to the
// generic malformed-URL category.
func safeURLError(err error) string {
	var esc url.EscapeError
	if errors.As(err, &esc) {
		return msg.URLEscapeCategory()
	}
	// The matcher text below is net/url's own English error output, not our
	// copy: it stays English on purpose while the returned categories come
	// from the msg table.
	raw := err.Error()
	switch {
	case strings.Contains(raw, "invalid control character"):
		return msg.URLControlCharCategory()
	case strings.Contains(raw, "invalid port"):
		return msg.URLPortCategory()
	case strings.Contains(raw, "missing protocol scheme"):
		return msg.URLSchemeCategory()
	case strings.Contains(raw, "first path segment in URL cannot contain colon"):
		return msg.URLFirstSegmentCategory()
	case strings.Contains(raw, "invalid character") && strings.Contains(raw, "in host name"):
		return msg.URLHostCharCategory()
	default:
		return msg.URLMalformedCategory()
	}
}

// isASCIIHost reports whether every rune of host is plain ASCII. IPv6
// literals (with or without a %zone) are ASCII and pass.
func isASCIIHost(host string) bool {
	for _, r := range host {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func slicesContains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
