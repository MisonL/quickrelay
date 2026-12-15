package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const sessionCookieName = "qr_console_session"

// AuthConfig configures the single administrator password and the derived
// console session cookie.
type AuthConfig struct {
	Password   string
	SessionTTL time.Duration
	Secret     []byte
	Now        func() time.Time
}

type authState struct {
	passwordHash string
	secret       []byte
	ttl          time.Duration
	now          func() time.Time
}

type sessionPayload struct {
	ExpiresAt int64 `json:"exp"`
}

func newAuthState(cfg AuthConfig) *authState {
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	secret := cfg.Secret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			panic(fmt.Sprintf("console: crypto/rand unavailable: %v", err))
		}
	}
	return &authState{
		passwordHash: hashPassword(cfg.Password),
		secret:       secret,
		ttl:          ttl,
		now:          now,
	}
}

// hashPassword derives an argon2id hash with a random salt, encoded as
// $argon2id$v=19$m=65536,t=1,p=4$salt$hash.
func hashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(fmt.Sprintf("console: crypto/rand unavailable: %v", err))
	}
	key := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=1,p=4$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

// verifyPassword checks password against an encoded argon2id hash in
// constant time.
func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (a *authState) sign(payload string) string {
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// issueCookie signs a session payload and sets it as an HttpOnly cookie.
func (a *authState) issueCookie(w http.ResponseWriter, r *http.Request) {
	raw, _ := json.Marshal(sessionPayload{ExpiresAt: a.now().Add(a.ttl).Unix()})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    payload + "." + a.sign(payload),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
}

// authenticated reports whether r carries a valid, unexpired console cookie.
func (a *authState) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	payload, sig, ok := strings.Cut(cookie.Value, ".")
	if !ok {
		return false
	}
	want := a.sign(payload)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var sp sessionPayload
	if err := json.Unmarshal(raw, &sp); err != nil {
		return false
	}
	return a.now().Unix() < sp.ExpiresAt
}
