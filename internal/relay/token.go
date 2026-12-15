package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// pairingCodeCharset excludes easily confused characters (0, O, 1, I).
const pairingCodeCharset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// newToken returns a 32-byte random token, base64url encoded without padding.
func newToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("relay: generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// newSessionID returns a 16-byte random hex session identifier.
func newSessionID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic(fmt.Sprintf("relay: crypto/rand unavailable: %v", err))
	}
	return hex.EncodeToString(raw)
}

// newPairingCode returns a six-character code formatted XXXX-XX.
func newPairingCode() string {
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		panic(fmt.Sprintf("relay: crypto/rand unavailable: %v", err))
	}
	out := make([]byte, 0, 7)
	for i, b := range raw {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, pairingCodeCharset[int(b)%len(pairingCodeCharset)])
	}
	return string(out)
}

// Fingerprint returns the first 8 bytes of SHA-256 over s as 16 hex chars.
// It is the only form in which pairing codes and tokens may appear in logs.
func Fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}
