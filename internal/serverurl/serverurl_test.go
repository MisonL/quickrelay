package serverurl

import (
	"strings"
	"testing"
)

// TestParseRejectsWhatHostCannotDial pins the shared server URL rules: the
// value must survive Go's net/url.Parse unchanged (no bad escapes, no
// backslashes or control characters in the authority/path, no whitespace) and
// pass the checks net/url itself is lenient about (userinfo, port 0 or 65536,
// a host that is only a colon, an empty hostname). Every rejected value here
// would otherwise be baked into a release binary that cannot connect.
func TestParseRejectsWhatHostCannotDial(t *testing.T) {
	bad := []string{
		"",                                    // empty
		"   ",                                 // whitespace only
		"relay.example.com",                   // no scheme
		"https://",                            // no host
		"https:///path",                       // empty host before the path
		"https://?x=1",                        // query with no authority at all
		"https://:443",                        // empty host with a port
		"ftp://relay.example.com",             // not http(s)
		"https://exa mple.com",                // whitespace inside the host
		"https://relay.example.com/x y",       // whitespace inside the value
		"https://relay.example.com:wrong",     // non-numeric port
		"https://user:pass@relay.example.com", // userinfo must not be baked in
		"https://u@relay.example.com",         // userinfo without a password
		"https://@relay.example.com",          // empty userinfo still carries @
		"https://relay.example.com:0",         // port 0 is not reachable
		"https://relay.example.com:65536",     // port above the 16-bit range
		"https://relay.example.com:",          // dangling colon, empty port
		`https://relay.example.com\bad`,       // backslash breaks the authority
		`https://relay.example.com/a\b`,       // backslash at the path position
		"https://relay.example.com/%zz",       // bad percent escape in the path
		"https://relay.example.com/\x01x",     // control character in the path
		"\x01https://relay.example.com",       // control character before the scheme
		"https://relay.example.com/p?x=%zz",   // bad percent escape in the query
		"https://relay.example.com/p?x=%2",    // truncated percent escape
		"https://relay.example.com/ x",        // non-ASCII space in the path
		"https://例え.jp",                       // non-ASCII host: u.String() percent-encodes it and DNS cannot resolve it
		"https://%E4%BE%8B.jp",                // percent-encoded IDN decodes to the same non-ASCII host
		"https://relay.example.com/\u200Bp",   // zero-width space (Cf) is not IsSpace/IsControl
		"\uFEFFhttps://relay.example.com",     // BOM (Cf) prefix
		"https://relay.example.com/\u202Ef",   // bidi override (Cf) in the path
		"https://relay.example.com/" + strings.Repeat("a", maxServerURLLength),
	}
	for _, raw := range bad {
		if u, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) = %v, want an error", raw, u)
		}
	}
}

func TestParseAcceptsUsableServerURLs(t *testing.T) {
	good := []string{
		"https://relay.example.com",
		"http://relay.example.com:8080/p",
		"https://relay.example.com:8443/base?x=1",
		"https://[::1]:8443/path",
		"HTTPS://relay.example.com", // net/url lowercases the scheme
		"https://relay.example.com:1",
		"https://relay.example.com:65535",
		// An unencoded semicolon in the query is legal in a URL (net/url.Parse
		// passes it through to http.NewRequest unchanged); only form-value
		// parsing rejects it, so the validator must not.
		"https://relay.example.test/base?x=a;b",
		"https://relay.example.test/base?a=1;b=2&c=3",
		"https://relay.example.com/p?sig=a%2Bb&x=1", // encoded value stays valid
		"https://xn--r8jz45g.jp",                    // punycode (ASCII) internationalized host
		"https://relay.example.com/" + strings.Repeat("a", maxServerURLLength-len("https://relay.example.com/")), // exactly at the length cap
	}
	for _, raw := range good {
		if _, err := Parse(raw); err != nil {
			t.Errorf("Parse(%q) = %v, want success", raw, err)
		}
	}
}

// TestParseSchemeAllowList pins the one difference between the host and the
// release gate: the host still dials explicit ws/wss addresses for debugging,
// while a baked value must be http(s).
func TestParseSchemeAllowList(t *testing.T) {
	for _, raw := range []string{"ws://relay.example.com/ws", "wss://relay.example.com/ws"} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) with release schemes = nil, want unsupported scheme", raw)
		}
		if _, err := Parse(raw, "http", "https", "ws", "wss"); err != nil {
			t.Errorf("Parse(%q) with host schemes = %v, want success", raw, err)
		}
	}
	// The error message names the offending scheme, not the URL's userinfo.
	_, err := Parse("https://user:pass@relay.example.com")
	if err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("userinfo error = %v, want it to mention credentials", err)
	}
	if err != nil && strings.Contains(err.Error(), "user:pass") {
		t.Fatalf("error message %q echoes credentials", err)
	}
}

// TestReleaseSchemesReturnsFreshCopy pins that the release policy cannot be
// mutated in place: changing the slice a caller received must not change what
// the next call returns or what Parse accepts by default.
func TestReleaseSchemesReturnsFreshCopy(t *testing.T) {
	got := ReleaseSchemes()
	if len(got) != 2 || got[0] != "http" || got[1] != "https" {
		t.Fatalf("ReleaseSchemes() = %v, want [http https]", got)
	}
	got[0] = "ws"
	got[1] = "wss"
	again := ReleaseSchemes()
	if len(again) != 2 || again[0] != "http" || again[1] != "https" {
		t.Fatalf("ReleaseSchemes() after mutating a returned copy = %v, want [http https]", again)
	}
	if _, err := Parse("ws://relay.example.com/ws"); err == nil {
		t.Fatal("Parse with default schemes accepted ws after a returned copy was mutated")
	}
}

// TestParseErrorsDoNotEchoValueFragments pins that rejected URLs never copy
// the raw value or a token-shaped fragment of it into the error text that
// reaches CI logs: net/url's own port error echoes the ":token" tail, the
// scheme check used to echo the scheme prefix, and the dangling-colon check
// echoed the host.
func TestParseErrorsDoNotEchoValueFragments(t *testing.T) {
	const marker = "ghpSECRETISHVALUE"
	for _, raw := range []string{
		"https://relay.example.test:" + marker, // net/url: invalid port ":<token>" after host
		marker + "://relay.example.test",       // scheme prefix must not be echoed
		"https://" + marker + ":",              // dangling colon host must not be echoed
		"https://relay.example.test/%zz" + marker,
	} {
		_, err := Parse(raw)
		if err == nil {
			t.Fatalf("Parse(%q) = nil, want an error", raw)
		}
		if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(marker)) {
			t.Errorf("Parse(%q) error echoes the value fragment: %v", raw, err)
		}
	}
	// The sanitized messages still say what was wrong.
	for raw, want := range map[string]string{
		"https://relay.example.test:" + marker:    "invalid port",
		marker + "://relay.example.test":          "unsupported server URL scheme",
		"https://" + marker + ":":                 "ends in a colon",
		"https://relay.example.test/%zz" + marker: "URL escape",
	} {
		_, err := Parse(raw)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %v, want it to mention %q", raw, err, want)
		}
	}
}
