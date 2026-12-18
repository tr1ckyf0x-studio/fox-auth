package foxauth

import (
	"context"
	"net/http"
	"net/netip"
	"time"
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

// SetVerify replaces the password check, to count how often it runs.
func (a *Auth) SetVerify(f func(hash, password string) (ok, outdated bool, err error)) { a.verify = f }

type Limiter = limiter

var (
	NewLimiter = newLimiter
	AddressKey = addressKey
)

func (l *limiter) Take(key string) (bool, time.Duration) { return l.take(key) }
func (l *limiter) GiveBack(key string)                   { l.giveBack(key) }
func (l *limiter) Reset(key string)                      { l.reset(key) }

func (l *limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// Route registers a visitor route the way later features do.
func (a *Auth) Route(pattern string, h http.HandlerFunc) { a.public(pattern, h) }

func (a *Auth) Fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.fail(w, r, what, err)
}

// SetHash replaces the password hashing, to count how often it runs.
func (a *Auth) SetHash(f func(password string) (string, error)) { a.hash = f }
