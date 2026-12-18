package foxauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// Kinds of one-time tokens in the store.
const (
	tokenReset   = "reset"   // password reset link
	tokenConfirm = "confirm" // email confirmation

	// State of a ceremony under way, see saveCeremony. Each has its own kind, so that what was
	// begun as one can never be finished as another.
	tokenPasskeyRegister = "passkey_register"
	tokenPasskeyLogin    = "passkey_login"
	tokenOIDC            = "oidc"
)

// Ids are 16 random bytes and secrets 32, both base64url without padding.
const (
	idBytes     = 16
	secretBytes = 32
)

var b64 = base64.RawURLEncoding

func randomString(n int) string {
	b := make([]byte, n)
	// crypto/rand.Read never returns an error since Go 1.24: it crashes the program instead.
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

func newID() string     { return randomString(idBytes) }
func newSecret() string { return randomString(secretBytes) }

// hashSecret is what the store keeps in place of a secret, so a leaked database
// cannot be used to sign in. The secrets are random, so a plain SHA-256 is enough.
// Every secret the library stores goes through here.
func hashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// fragmentLink builds a front-end link that carries a secret in the #fragment, so the
// secret reaches neither server logs nor the Referer header.
func fragmentLink(base, path, secret string) string {
	return base + path + "#token=" + secret
}
