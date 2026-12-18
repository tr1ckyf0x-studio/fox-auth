package foxauth

import (
	"context"
	"crypto/x509"
	"net"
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

var (
	FragmentLink = fragmentLink
	RedactLetter = redactLetter
)

var (
	NormalizeUsername = normalizeUsername
	NormalizeEmail    = normalizeEmail
	CheckPolicy       = checkPolicy
	HashPassword      = currentArgon().hashNow
	VerifyPassword    = currentArgon().verifyNow
)

func StartSession(a *Auth, w http.ResponseWriter, r *http.Request, userID string) error {
	return a.startSession(w, r, userID)
}

func (a *Auth) ClientIP(r *http.Request) netip.Addr { return a.clientIP(r) }

func SessionFrom(ctx context.Context) (Session, bool) { return sessionFrom(ctx) }

// SetVerify replaces the password check, to count how often it runs.
func (a *Auth) SetVerify(f func(hash, password string) (ok, outdated bool, err error)) {
	a.verify = func(_ context.Context, hash, password string) (bool, bool, error) { return f(hash, password) }
}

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
func (a *Auth) SetHash(f func(password string) (string, error)) {
	a.hash = func(_ context.Context, password string) (string, error) { return f(password) }
}

func (a *Auth) Hash(password string) (string, error) { return a.hash(context.Background(), password) }
func (a *Auth) Verify(hash, password string) (ok, outdated bool, err error) {
	return a.verify(context.Background(), hash, password)
}
func (a *Auth) DummyHash() string { return a.dummyHash }

// hashNow and verifyNow are for tests that have no request whose end could matter.
func (p argonParams) hashNow(password string) (string, error) {
	return p.hash(context.Background(), password)
}
func (p argonParams) verifyNow(hash, password string) (ok, outdated bool, err error) {
	return p.verify(context.Background(), hash, password)
}

// cheapArgon makes hashing take microseconds. Only tests can ask for it.
var cheapArgon = argonParams{memory: 64, time: 1, threads: 1}

var (
	CheapHash   = cheapArgon.hashNow
	CheapVerify = cheapArgon.verifyNow
)

// HoldHashSlots makes every password hash wait until release is called.
func HoldHashSlots() (release func()) {
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
	}
	return func() {
		for range cap(hashSlots) {
			<-hashSlots
		}
	}
}

// UseCheapHashes is what newTestAuth does; UseRealHashes takes it back for tests of the
// hashing itself.
func (a *Auth) UseCheapHashes() { a.useArgon(cheapArgon) }
func (a *Auth) UseRealHashes()  { a.useArgon(currentArgon()) }

// RouteSMTP sends the connections of a mailer made by NewSMTPMailer to addr and trusts roots.
func RouteSMTP(m Mailer, addr string, roots *x509.CertPool) {
	s := m.(*smtpMailer)
	s.tls.RootCAs = roots
	s.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
}

// OIDCTimeout is the limit of one request to the provider.
func (a *Auth) OIDCTimeout() time.Duration { return a.oidc.http.Timeout }
