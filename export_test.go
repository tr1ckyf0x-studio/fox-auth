package foxauth

import (
	"context"
	"net/http"
	"net/netip"
)

// Bridges for the external test package; compiled only in tests.

func (a *Auth) Config() Config { return a.cfg }

var (
	NewID      = newID
	NewSecret  = newSecret
	HashSecret = hashSecret
)

var FragmentLink = fragmentLink

var (
	NormalizeUsername = normalizeUsername
	NormalizeEmail    = normalizeEmail
	CheckPolicy       = checkPolicy
	HashPassword      = hashPassword
	VerifyPassword    = verifyPassword
)

func StartSession(a *Auth, w http.ResponseWriter, r *http.Request, userID string) error {
	return a.startSession(w, r, userID)
}

func (a *Auth) ClientIP(r *http.Request) netip.Addr { return a.clientIP(r) }

func SessionFrom(ctx context.Context) (Session, bool) { return sessionFrom(ctx) }
