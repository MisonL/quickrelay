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

// TestElevatedRelaunchCarriesLegacyFileAuditSwitch pins review Y1: when the
// operator enabled the opt-in through QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT only,
// the sudo relaunch must carry the resolved value on the command line, because
// sudo's default env_reset strips the env slot just like it strips
// QUICKRELAY_SERVER (which is already passed explicitly as --server). The
// child then runs with the same switch the outer process resolved; a later
// explicit flag in the inherited args still wins (Go's flag package keeps the
// last value).
func TestElevatedRelaunchCarriesLegacyFileAuditSwitch(t *testing.T) {
	cases := []struct {
		name     string
		env      string
		args     []string
		wantFlag string
	}{
		{
			name:     "env only enables the switch",
			env:      "true",
			args:     []string{"--server", "http://127.0.0.1:9000"},
			wantFlag: "--allow-legacy-file-audit=true",
		},
		{
			name:     "env unset resolves to the off default",
			env:      "",
			args:     []string{"--server", "http://127.0.0.1:9000"},
			wantFlag: "--allow-legacy-file-audit=false",
		},
		{
			name:     "explicit flag overrides the env default",
			env:      "true",
			args:     []string{"--server", "http://127.0.0.1:9000", "--allow-legacy-file-audit=false"},
			wantFlag: "--allow-legacy-file-audit=false",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("QUICKRELAY_SERVER", "")
			t.Setenv("QUICKRELAY_ALLOW_LEGACY_FILE_AUDIT", tc.env)
			prevElevated, prevEnsure := hostIsElevated, hostEnsureElevated
			t.Cleanup(func() { hostIsElevated, hostEnsureElevated = prevElevated, prevEnsure })
			hostIsElevated = func() bool { return false }
			var got []string
			hostEnsureElevated = func(args []string) (bool, error) {
				got = append([]string(nil), args...)
				return true, nil
			}
			var out, errOut bytes.Buffer
			code, ran := runWithSession(tc.args, &out, &errOut)
			if code != 0 || ran {
				t.Fatalf("elevation launcher = (%d, %v), want (0, false), stderr=%q", code, ran, errOut.String())
			}
			for _, a := range got {
				if a == tc.wantFlag {
					return
				}
			}
			t.Fatalf("elevated args %v do not carry %s", got, tc.wantFlag)
		})
	}
}
