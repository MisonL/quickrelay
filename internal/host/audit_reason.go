package host

import (
	"sort"
	"strings"
	"unicode"
)

// maxAuditReasonBytes bounds the failure reason recorded in a file audit
// frame. The reason is a short diagnostic that has to fit one line in the
// console audit table and one JSONL field, not a transcript of the operation.
const maxAuditReasonBytes = 200

// auditReasonTruncatedMarker ends a reason that was cut short, so a reader
// knows the text is incomplete rather than the whole error.
const auditReasonTruncatedMarker = "…（已截断）"

// auditPathPair maps a native filesystem path to the SFTP path the audit
// records. The two differ on Windows (the native form uses backslashes and a
// drive letter, the SFTP form a leading slash).
type auditPathPair struct {
	native string
	sftp   string
}

// auditReason returns the one-line reason recorded for a failed file
// operation, or an empty string when there is no error to record.
//
// The text comes from the filesystem error alone. It never carries the
// operator's command text: a command failure is expressed by its exit code,
// and its stderr stays out of the audit because it can echo user input.
//
// Native paths are rewritten back to the SFTP form the audit already records,
// so the reason cannot leak the host-side path spelling. Without this the
// same file would appear twice in one record, in two spellings.
func auditReason(err error, pairs ...auditPathPair) string {
	if err == nil {
		return ""
	}
	text := replaceNativePaths(err.Error(), pairs)
	return truncateAuditReason(cleanAuditReason(text))
}

// replaceNativePaths rewrites the native paths in text to their SFTP form.
// Longer paths are replaced first, so a path that is a prefix of another one
// cannot corrupt the longer match.
//
// The replacement is a plain whole-string substitution, so it relies on two
// things the caller must guarantee: text is a filesystem error message (the
// path shows up in the error's own path field, not as unrelated prose), and
// every pair is one of the exact paths the audited operation touched. Under
// those conditions a stray occurrence of the native path is still the same
// path and rewriting it is what the audit wants. Reusing this on free-form
// text would rewrite every matching substring, so a caller that has no such
// guarantee must narrow the text to the error's path field first.
func replaceNativePaths(text string, pairs []auditPathPair) string {
	usable := make([]auditPathPair, 0, len(pairs))
	for _, p := range pairs {
		if p.native != "" && p.native != p.sftp {
			usable = append(usable, p)
		}
	}
	sort.Slice(usable, func(i, j int) bool { return len(usable[i].native) > len(usable[j].native) })
	for _, p := range usable {
		text = strings.ReplaceAll(text, p.native, p.sftp)
	}
	return text
}

// cleanAuditReason folds the text into a single line: every run of spaces and
// control characters becomes one space and both ends are trimmed. Text that
// holds nothing but whitespace and control characters cleans down to an empty
// string, which is not recorded.
//
// Format characters (unicode.Cf) are folded too, not just the control
// characters (unicode.Cc). A bidi override or a zero-width joiner survives
// HTML escaping unchanged, so one left in the record would make the console
// render the line in an order that differs from what the audit file holds.
// Folding them at write time keeps the two identical; the exact path stays
// in the record's own path field either way.
func cleanAuditReason(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	space := false
	for _, r := range text {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// truncateAuditReason cuts the text to maxAuditReasonBytes on a rune
// boundary and marks it as cut short. A multi-byte character is never split,
// so the recorded text always stays valid UTF-8.
func truncateAuditReason(text string) string {
	if len(text) <= maxAuditReasonBytes {
		return text
	}
	// The marker and the space in front of it are part of the budget.
	budget := maxAuditReasonBytes - len(auditReasonTruncatedMarker) - 1
	if budget < 0 {
		budget = 0
	}
	cut := strings.TrimRight(truncateRunes(text, budget), " ")
	if cut == "" {
		return auditReasonTruncatedMarker
	}
	return cut + " " + auditReasonTruncatedMarker
}
