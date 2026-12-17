package host

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestAuditReasonEmptyWithoutError pins that a successful operation records
// no reason at all.
func TestAuditReasonEmptyWithoutError(t *testing.T) {
	if got := auditReason(nil); got != "" {
		t.Fatalf("reason for no error = %q, want empty", got)
	}
}

// TestAuditReasonCleansControlCharacters pins that the recorded reason is a
// single line: a filesystem error may carry newlines or tabs, and the audit
// record must not grow extra rows out of them.
func TestAuditReasonCleansControlCharacters(t *testing.T) {
	err := errors.New("first line\nsecond\tcolumn\r\nthird")
	got := auditReason(err)
	if strings.ContainsAny(got, "\n\r\t") {
		t.Fatalf("reason = %q, want a single line without control characters", got)
	}
	if want := "first line second column third"; got != want {
		t.Fatalf("reason = %q, want %q", got, want)
	}
	// A reason made only of control characters carries nothing to record.
	if got := auditReason(errors.New("\n\t\r")); got != "" {
		t.Fatalf("reason for a control-only error = %q, want empty", got)
	}
}

// TestAuditReasonTruncatesMultiByteError pins the length bound: the reason
// stays within 200 bytes and never cuts a multi-byte character in half.
func TestAuditReasonTruncatesMultiByteError(t *testing.T) {
	// A Chinese error text is three bytes per character, so a byte-wise cut
	// would split it.
	long := strings.Repeat("文件不存在", 200)
	got := auditReason(errors.New(long))
	if len(got) > maxAuditReasonBytes {
		t.Fatalf("reason length = %d bytes, want <= %d", len(got), maxAuditReasonBytes)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("reason = %q, want valid UTF-8 without a half rune", got)
	}
	if !strings.HasSuffix(got, auditReasonTruncatedMarker) {
		t.Fatalf("reason = %q, want the truncation marker %q", got, auditReasonTruncatedMarker)
	}
	if !strings.HasPrefix(got, "文件不存在") {
		t.Fatalf("reason = %q, want the beginning of the error text", got)
	}
	// The cut must not land inside a rune: every kept character is complete.
	for _, r := range got {
		if r == utf8.RuneError {
			t.Fatalf("reason = %q, want no replacement rune", got)
		}
	}
}

// TestAuditReasonKeepsShortError pins that a short error is recorded whole.
func TestAuditReasonKeepsShortError(t *testing.T) {
	got := auditReason(errors.New("permission denied"))
	if got != "permission denied" {
		t.Fatalf("reason = %q, want %q", got, "permission denied")
	}
}

// TestAuditReasonRewritesNativePath pins that the reason names the path the
// way the audit records it. The native form (backslashes and a drive letter
// on Windows) is the host's own spelling and must not leak into the record.
func TestAuditReasonRewritesNativePath(t *testing.T) {
	err := &fs.PathError{Op: "open", Path: `C:\srv\missing.bin`, Err: errors.New("file does not exist")}
	got := auditReason(err, auditPathPair{native: `C:\srv\missing.bin`, sftp: "/C:/srv/missing.bin"})
	if strings.Contains(got, `C:\srv\missing.bin`) {
		t.Fatalf("reason = %q, want the native path rewritten", got)
	}
	if !strings.Contains(got, "/C:/srv/missing.bin") {
		t.Fatalf("reason = %q, want the SFTP path", got)
	}
	if strings.ContainsAny(got, "\n\r") {
		t.Fatalf("reason = %q, want a single line", got)
	}
}

// TestAuditReasonRewritesLongestPathFirst pins that a path that is a prefix
// of another one does not corrupt the longer match.
func TestAuditReasonRewritesLongestPathFirst(t *testing.T) {
	err := fmt.Errorf("rename %s", "/srv/data/long.bin")
	got := auditReason(err,
		auditPathPair{native: "/srv/data", sftp: "/remote/short"},
		auditPathPair{native: "/srv/data/long.bin", sftp: "/remote/long.bin"},
	)
	if got != "rename /remote/long.bin" {
		t.Fatalf("reason = %q, want %q", got, "rename /remote/long.bin")
	}
}

// TestAuditReasonIgnoresIdenticalPathPair pins that a path with the same
// spelling on both sides is left alone.
func TestAuditReasonIgnoresIdenticalPathPair(t *testing.T) {
	got := auditReason(errors.New("remove /srv/data.bin: no such file"),
		auditPathPair{native: "/srv/data.bin", sftp: "/srv/data.bin"})
	if got != "remove /srv/data.bin: no such file" {
		t.Fatalf("reason = %q, want the error text unchanged", got)
	}
}

// TestAuditReasonFoldsFormatCharacters pins that format characters (bidi
// overrides, zero-width joiners) are folded like control characters: they
// survive HTML escaping, so one left in the record would make the console
// display a line that differs from what the audit file holds. Folding turns
// each run of them into one space, the same way a newline or tab is folded.
func TestAuditReasonFoldsFormatCharacters(t *testing.T) {
	// U+202E RIGHT-TO-LEFT OVERRIDE wrapped around visible text, plus a
	// U+200D ZERO WIDTH JOINER.
	got := auditReason(errors.New("open ‮evil‍file.txt: no such file"))
	if got != "open evil file.txt: no such file" {
		t.Fatalf("reason = %q, want format characters folded to spaces", got)
	}
	// A reason made only of format characters carries nothing to record.
	if got := auditReason(errors.New("‮‍")); got != "" {
		t.Fatalf("reason for a format-only error = %q, want empty", got)
	}
}
