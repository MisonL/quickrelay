package host

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Structural guards for the "decided once at handshake" invariant (review
// X5). The behavioural cases in nego_test.go can only watch a bounded window
// after a second registered frame (decisionStabilityWindow); they stay green
// when a flip is deferred past the window. The invariant that actually makes
// the "once per connection" promise is the shape of client.go: exactly one
// write to Conn.fileAuditOK, inside connectOnce, and a readLoop that never
// revisits the registered frame. These guards read the source for that, the
// same way build_script_test.go reads build.sh.

// stripLineComments removes // comment text so prose that names the field
// cannot satisfy or trip the write-count guard.
func stripLineComments(src string) string {
	var out strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		out.WriteString(line)
		out.WriteString("\n")
	}
	return out.String()
}

// topLevelFunc matches the next column-0 function header, which ends the text
// of the function being extracted (closures inside are indented).
var topLevelFunc = regexp.MustCompile("\nfunc ")

// sourceFunctionBody returns src from the first occurrence of header to the
// next line that starts a top-level function (column-0 "func "), which is
// where the enclosing function's text ends.
func sourceFunctionBody(t *testing.T, src, header string) string {
	t.Helper()
	start := strings.Index(src, header)
	if start < 0 {
		t.Fatalf("guarded source: function %q not found - the guard's anchor is stale", header)
	}
	rest := src[start+1:]
	if idx := topLevelFunc.FindStringIndex(rest); idx != nil {
		return src[start : start+1+idx[0]]
	}
	return src[start:]
}

func TestFileAuditProbeWriteSitesAreGuarded(t *testing.T) {
	raw, err := os.ReadFile("client.go")
	if err != nil {
		t.Fatalf("read client.go: %v", err)
	}
	src := stripLineComments(string(raw))

	// Every write shape of the field (RE2 has no lookahead, so two patterns):
	// the composite-literal key "fileAuditOK:" (the field name belongs to Conn
	// alone, so any key is this field) and selector assignments
	// ".fileAuditOK =", excluding the "==" of a comparison.
	keySite := regexp.MustCompile(`\bfileAuditOK:`)
	selSite := regexp.MustCompile(`\.fileAuditOK\s*=[^=]`)
	countWrites := func(text string) int {
		return len(keySite.FindAllString(text, -1)) + len(selSite.FindAllString(text, -1))
	}
	if n := countWrites(src); n != 1 {
		t.Errorf("client.go has %d writes to fileAuditOK, want exactly 1: the field is decided once at handshake and never revised (see the field comment on Conn.fileAuditOK)", n)
	}

	connectOnce := sourceFunctionBody(t, src, "func connectOnce(")
	if n := countWrites(connectOnce); n != 1 {
		t.Errorf("connectOnce has %d writes to fileAuditOK, want exactly 1: the single handshake assignment", n)
	}

	readLoop := sourceFunctionBody(t, src, "func (c *Conn) readLoop()")
	if strings.Contains(readLoop, "FrameRegistered") {
		t.Errorf("readLoop references FrameRegistered: the loop must not re-read registered frames, or the handshake decision is no longer once per connection")
	}
}

// TestHandshakeNoteWrapGuardUsesThePinnedHelper closes the hole the F5-4 pins
// left open (review E6-2): TestTerminalColumnsRuler pins the threshold
// constant and the helper's boundary, but nothing noticed when the call site
// in TestHandshakeNotesUndeclaredFileAudit stopped calling the helper - an
// inline literal comparison or deleting the guard outright both stayed
// green. This guard reads nego_test.go and requires the wrap decision to be
// exactly the helper call, so a bypass has to move this test too.
func TestHandshakeNoteWrapGuardUsesThePinnedHelper(t *testing.T) {
	raw, err := os.ReadFile("nego_test.go")
	if err != nil {
		t.Fatalf("read nego_test.go: %v", err)
	}
	src := stripLineComments(string(raw))
	body := sourceFunctionBody(t, src, "func TestHandshakeNotesUndeclaredFileAudit(")

	guardCall := regexp.MustCompile(`if w := terminalColumns\(line\); !noteLineFitsWrapGuard\(line\) \{`)
	if n := len(guardCall.FindAllString(body, -1)); n != 1 {
		t.Errorf("TestHandshakeNotesUndeclaredFileAudit has %d wrap-guard calls of the pinned form, want exactly 1 (`if w := terminalColumns(line); !noteLineFitsWrapGuard(line) {`): an inline literal comparison or a deleted guard bypasses noteWrapGuardColumns and the F5-4 pins", n)
	}
	inline := regexp.MustCompile(`terminalColumns\(line\)\s*[<>]=?\s*[0-9]`)
	if n := len(inline.FindAllString(body, -1)); n != 0 {
		t.Errorf("TestHandshakeNotesUndeclaredFileAudit compares terminalColumns(line) against a literal %d time(s), want 0: the threshold belongs to noteWrapGuardColumns via noteLineFitsWrapGuard", n)
	}
}
