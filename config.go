package foxauth

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Config describes one service's sign-in. Only PublicURL is required.
type Config struct {
	PublicURL    string       // "https://example.com": passkey domain, origin, links
	SiteName     string       // in letters and passkey dialogs; empty means the host of PublicURL
	Identifier   Identifier   // empty means ByUsername
	Registration Registration // empty means Closed, the safe choice
	// Zero means the default: 90 days, 7 days, 24 hours, 24 hours.
	SessionTTL, InviteTTL, ResetTTL, ConfirmTTL time.Duration
	// TrustedProxies are the addresses of the proxies in front of the service, and of nobody else:
	// only they are believed when they say where a request came from. Empty: no header counts.
	TrustedProxies []netip.Prefix
	// ClientIPHeader is such as "CF-Connecting-IP". It is believed only when the peer and every
	// X-Forwarded-For hop are in TrustedProxies; an untrusted hop is the visitor's address and wins.
	ClientIPHeader string
	OIDC           *OIDCConfig // nil: off
	Mailer         Mailer      // nil: no letters
	// MailText writes the letters, for a service that wants its own words or language. The link is
	// the one thing a letter must contain. nil means short plain English.
	MailText func(kind MailKind, link string) (subject, text string)
	Links    Links            // front-end paths
	Logger   *slog.Logger     // nil: slog.Default()
	Now      func() time.Time // nil: time.Now; tests move the clock with it
}

// Links are the front-end paths the library puts in letters and redirects to.
// A secret is appended as "#token=...". Login is the sign-in page: the letter to somebody who is
// already registered leads there.
type Links struct{ Invite, Setup, Reset, Confirm, AfterLogin, Login string }

// OIDCConfig is one external OpenID Connect provider, such as Authentik, Keycloak or Google. The
// redirect URL to register there is PublicURL + "/api/auth/oidc/callback".
type OIDCConfig struct {
	Name                   string // for the button on the sign-in page
	Issuer                 string // exactly as the provider writes it, a trailing slash included
	ClientID, ClientSecret string
	Scopes                 []string // default: openid profile email; "openid" must be among them
	// GroupsClaim is the claim with a person's groups, "groups" by default. It is read from the ID
	// token or else from userinfo. If it is in neither, the person counts as in no group and the log
	// gets a warning: usually Scopes lacks the one with which the provider sends the claim.
	GroupsClaim string
	// RequiredGroup lets in only its members, whatever Registration says. It is checked at every
	// sign-in, not during a session; a sign-in that finds somebody no longer in it also ends their
	// other sessions. Empty: Registration decides who gets an account.
	RequiredGroup string
	// AdminGroup makes its members admins and everybody else users, at every sign-in. Empty: the
	// provider has no say in roles.
	AdminGroup string
}

// Message is one letter, in plain text.
type Message struct{ To, Subject, Text string }

// Mailer sends letters, see NewSMTPMailer. Send runs in a goroutine of its own, possibly several
// at once, and must respect ctx. A letter carries a secret link, so keep it out of logs.
type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Auth is the sign-in machinery of one service.
type Auth struct {
	cfg   Config
	store Store
	csrf  *http.CrossOriginProtection
	// webauthn checks passkeys, see passkey.go.
	webauthn *webauthn.WebAuthn
	// oidc talks to the provider, see oidc_client.go. It is nil without Config.OIDC.
	oidc *oidcClient

	sweepMu   sync.Mutex
	lastSweep time.Time // when expired sessions were last deleted

	mux *http.ServeMux // every route under /api/auth/, see http.go

	// Guesses at passwords are limited per account and per address, see handleLogin. Sign-ins by
	// passkey count against the address too.
	byAccount, byAddress *limiter
	// byInvite limits guesses at invite tokens per address, on /register and /invite/check.
	byInvite *limiter
	// byReset limits guesses at password reset tokens per address.
	byReset *limiter
	// byForgot limits requests for a reset letter per address.
	byForgot *limiter
	// byConfirm limits guesses at confirmation tokens per address.
	byConfirm *limiter
	// byEmailChange limits requests to change the address per account.
	byEmailChange *limiter
	// byPasskeyBegin limits how many passkey sign-ins an address may begin: each stores a ceremony.
	// It is apart from byAddress, because a sign-in page may begin one each time it is opened.
	byPasskeyBegin *limiter
	// byOIDCStart does the same for sign-ins through the provider.
	byOIDCStart *limiter
	// byMail and byResetMail limit the letters to one email address; password resets have their own
	// budget. A request counts even if it sends nothing, because the count must not show whether
	// the address has an account. So a stranger can use up either budget for an hour, but not
	// keep somebody from resetting their password merely by registering with their address.
	byMail, byResetMail *limiter
	// letters counts what inBackground has started, see Wait.
	letters sync.WaitGroup
	// verify and hash check and make password hashes, see useArgon; tests replace them to count the calls.
	verify func(ctx context.Context, hash, password string) (ok, outdated bool, err error)
	hash   func(ctx context.Context, password string) (string, error)
	// dummyHash is checked when there is no password to check, so that an unknown account costs
	// the same time as a known one.
	dummyHash string
}

// New checks cfg, fills in the defaults and returns the Auth.
func New(ctx context.Context, cfg Config, store Store) (*Auth, error) {
	if store == nil {
		return nil, errors.New("foxauth: store is nil")
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	// Behind a front-end server the Host header may not be the public one, so the public
	// origin is trusted explicitly.
	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(cfg.PublicURL); err != nil {
		return nil, fmt.Errorf("foxauth: PublicURL as a trusted origin: %w", err)
	}
	passkeys, err := newWebAuthn(cfg)
	if err != nil {
		return nil, fmt.Errorf("foxauth: PublicURL as the address of passkeys: %w", err)
	}
	a := &Auth{
		cfg:       cfg,
		store:     store,
		csrf:      csrf,
		webauthn:  passkeys,
		mux:       http.NewServeMux(),
		byAccount: newLimiter(cfg.Now, maxAccountAttempts, attemptWindow),
		byAddress: newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byInvite:  newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byReset:   newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byForgot:  newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byConfirm: newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byMail:    newLimiter(cfg.Now, maxLettersPerHour, time.Hour),

		byResetMail:    newLimiter(cfg.Now, maxLettersPerHour, time.Hour),
		byEmailChange:  newLimiter(cfg.Now, maxEmailChanges, attemptWindow),
		byPasskeyBegin: newLimiter(cfg.Now, maxPasskeyBegins, attemptWindow),
		byOIDCStart:    newLimiter(cfg.Now, maxOIDCStarts, attemptWindow),
	}
	if cfg.OIDC != nil {
		a.oidc = newOIDCClient(cfg)
	}
	a.useArgon(currentArgon())
	a.registerRoutes()
	return a, nil
}

// useArgon sets how passwords are hashed. New calls it with currentArgon; only tests call it
// with anything else.
func (a *Auth) useArgon(p argonParams) {
	a.hash, a.verify = p.hash, p.verify
	// Random bytes in place of a real hash, so no password matches it and New need not hash anything.
	salt, key := make([]byte, saltLen), make([]byte, keyLen)
	rand.Read(salt) // never fails, see its documentation
	rand.Read(key)
	a.dummyHash = p.encode(salt, key)
}

// normalize works on its own copy of the config, so the caller's value is never changed.
func (c *Config) normalize() error {
	publicURL, err := cleanPublicURL(c.PublicURL)
	if err != nil {
		return err
	}
	c.PublicURL = publicURL

	switch c.Identifier {
	case "":
		c.Identifier = ByUsername
	case ByUsername, ByEmail:
	default:
		return fmt.Errorf("foxauth: Identifier %q is unknown", c.Identifier)
	}
	switch c.Registration {
	case "":
		c.Registration = Closed
	case Open, InviteOnly, Closed:
	default:
		return fmt.Errorf("foxauth: Registration %q is unknown", c.Registration)
	}
	// With the email as the login nobody can be told apart without a confirmed address,
	// so open sign-up has to send a letter.
	if c.Identifier == ByEmail && c.Registration == Open && c.Mailer == nil {
		return errors.New("foxauth: Mailer is required when Identifier is email and Registration is open")
	}

	if o := c.OIDC; o != nil {
		if o.Issuer == "" {
			return errors.New("foxauth: OIDC.Issuer is empty")
		}
		// Whoever could change the provider's answers on the way could sign in as anybody.
		if u, err := url.Parse(o.Issuer); err != nil || u.Hostname() == "" || !httpsOrLocalhost(u) {
			return fmt.Errorf("foxauth: OIDC.Issuer %q must be an https URL (http is allowed only for localhost)", o.Issuer)
		}
		if o.ClientID == "" {
			return errors.New("foxauth: OIDC.ClientID is empty")
		}
		copied := *o
		if len(copied.Scopes) == 0 {
			copied.Scopes = []string{"openid", "profile", "email"}
		}
		copied.Scopes = slices.Clone(copied.Scopes)
		if !slices.Contains(copied.Scopes, "openid") { // without it the provider sends no ID token
			return errors.New(`foxauth: OIDC.Scopes must include "openid"`)
		}
		if copied.GroupsClaim == "" {
			copied.GroupsClaim = "groups"
		}
		c.OIDC = &copied
	}

	// Nobody could be believed to send the header, so it would silently never be used.
	if c.ClientIPHeader != "" && len(c.TrustedProxies) == 0 {
		return errors.New("foxauth: ClientIPHeader needs TrustedProxies, whose word about the visitor's address counts")
	}
	c.TrustedProxies = slices.Clone(c.TrustedProxies)

	for _, ttl := range []struct {
		name     string
		value    *time.Duration
		fallback time.Duration
	}{
		{"SessionTTL", &c.SessionTTL, 90 * 24 * time.Hour}, {"InviteTTL", &c.InviteTTL, 7 * 24 * time.Hour},
		{"ResetTTL", &c.ResetTTL, 24 * time.Hour}, {"ConfirmTTL", &c.ConfirmTTL, 24 * time.Hour},
	} {
		if *ttl.value < 0 { // whatever it is for would have expired before it began
			return fmt.Errorf("foxauth: %s %v is negative", ttl.name, *ttl.value)
		}
		*ttl.value = cmp.Or(*ttl.value, ttl.fallback)
	}

	defaultString(&c.Links.Invite, "/invite")
	defaultString(&c.Links.Setup, "/setup")
	defaultString(&c.Links.Reset, "/reset")
	defaultString(&c.Links.Confirm, "/confirm")
	defaultString(&c.Links.AfterLogin, "/")
	defaultString(&c.Links.Login, "/login")
	if err := c.Links.check(); err != nil {
		return err
	}

	if c.MailText == nil {
		_, host, _ := strings.Cut(c.PublicURL, "://")
		c.MailText = defaultMailText(cmp.Or(c.SiteName, host), c.ResetTTL, c.ConfirmTTL)
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return nil
}

// check refuses what is not a path on this site. The paths are appended to PublicURL, where "invite"
// would become part of the host name, and browsers read "//name" as another site.
func (l Links) check() error {
	for _, p := range []struct{ name, path string }{
		{"Invite", l.Invite}, {"Setup", l.Setup}, {"Reset", l.Reset},
		{"Confirm", l.Confirm}, {"AfterLogin", l.AfterLogin}, {"Login", l.Login},
	} {
		if !strings.HasPrefix(p.path, "/") || strings.HasPrefix(p.path, "//") {
			return fmt.Errorf("foxauth: Links.%s %q must start with exactly one slash", p.name, p.path)
		}
	}
	return nil
}

// cleanPublicURL accepts only an origin: scheme and host, nothing else. Passkeys are
// bound to it, so a path or a query would be a mistake worth catching early.
func cleanPublicURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("foxauth: PublicURL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("foxauth: PublicURL is not a URL: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("foxauth: PublicURL %q has no host", raw)
	}
	if !httpsOrLocalhost(u) {
		return "", fmt.Errorf("foxauth: PublicURL %q must be https (http is allowed only for localhost)", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("foxauth: PublicURL %q must hold only a scheme and a host, no path", raw)
	}
	// url.Parse lower-cases the scheme; the host is lower-cased here, so the comparisons that
	// look at the scheme (secure cookies) and the origin checks see one spelling.
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

func httpsOrLocalhost(u *url.URL) bool {
	return u.Scheme == "https" || u.Scheme == "http" && u.Hostname() == "localhost"
}

func defaultString(s *string, def string) {
	if *s == "" {
		*s = def
	}
}
