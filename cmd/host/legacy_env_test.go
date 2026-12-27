package main

import (
	"bytes"
	"testing"
)

// TestLegacyFileAuditEnvDefaultStrictSet pins the accepted set of
// QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT to exactly what the error copy and the
// docs promise: the empty value and the four lowercase literals true/1/false/0.
// Everything else - including case variants, surrounding whitespace and a
// whitespace-only value - fails at startup instead of quietly selecting a
// default (review Y3).
func TestLegacyFileAuditEnvDefaultStrictSet(t *testing.T) {
	cases := []struct {
		raw    string
		wantOK bool
		want   bool
	}{
		{"", true, false},
		{"true", true, true},
		{"1", true, true},
		{"false", true, false},
		{"0", true, false},
		// Accepted by the old TrimSpace+ToLower parser, rejected now.
		{"TRUE", false, false},
		{"True", false, false},
		{" true ", false, false},
		{"true ", false, false},
		{" true", false, false},
		{" ", false, false},
		{"\t", false, false},
		// Plain typos and other truthy-looking words.
		{"yes", false, false},
		{"ture", false, false},
		{"2", false, false},
		{"on", false, false},
		{"off", false, false},
	}
	for _, tc := range cases {
		got, err := legacyFileAuditEnvDefault(tc.raw)
		if tc.wantOK {
			if err != nil || got != tc.want {
				t.Errorf("legacyFileAuditEnvDefault(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
			}
			continue
		}
		if err == nil {
			t.Errorf("legacyFileAuditEnvDefault(%q) = (%v, nil), want a startup rejection", tc.raw, got)
		}
	}
}

// TestLegacyFileAuditBadEnvFailsStartup pins the run-level half of Y5: a
// malformed env value exits 2 with the rejection line on stderr, and it keeps
// doing so even when the flag itself is given explicitly (the host validates
// the env slot unconditionally - a documented difference from cmd/server's
// "explicit flag wins" rule, review Y13).
func TestLegacyFileAuditBadEnvFailsStartup(t *testing.T) {
	t.Setenv("QUICKRELAY_SERVER", "")
	t.Setenv("QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT", "yes")
	var out, errOut bytes.Buffer
	code := run([]string{"--server", "http://127.0.0.1:9000", "--allow-legacy-file-audit=false"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("run with a bad env value = %d, want 2 (stderr=%q)", code, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT")) {
		t.Fatalf("stderr does not name the env slot: %q", errOut.String())
	}
}
