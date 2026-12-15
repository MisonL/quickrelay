package relay

import "testing"

func TestFingerprint(t *testing.T) {
	fp := Fingerprint("secret-token-value")
	if len(fp) != 16 {
		t.Fatalf("fingerprint %q length = %d, want 16 hex chars", fp, len(fp))
	}
	if fp != Fingerprint("secret-token-value") {
		t.Fatal("fingerprint is not deterministic")
	}
	if fp == Fingerprint("another-token") {
		t.Fatal("different inputs produced the same fingerprint")
	}
}

func TestPairingCodeFormat(t *testing.T) {
	for i := 0; i < 200; i++ {
		code := newPairingCode()
		if !validCode(code) {
			t.Fatalf("pairing code %q outside safe charset/format", code)
		}
	}
}
