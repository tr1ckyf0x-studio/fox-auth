package foxauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config describes one service's sign-in. Only PublicURL is required.
type Config struct {
	PublicURL    string // "https://example.com": passkey domain, origin, links
	SiteName     string
	Identifier   Identifier   // empty means ByUsername
	Registration Registration // empty means Closed, the safe choice
	// Zero means the default: 90 days, 7 days, 24 hours, 24 hours.
	SessionTTL, InviteTTL, ResetTTL, ConfirmTTL time.Duration
	TrustedProxies                              []netip.Prefix
	// ClientIPHeader is such as "CF-Connecting-IP". It is believed only when the peer and every
	// X-Forwarded-For hop are in TrustedProxies; an untrusted hop is the visitor's address and wins.
	ClientIPHeader string
	OIDC           *OIDCConfig // nil: off
	Mailer         Mailer      // nil: no letters
	Links          Links       // front-end paths
	Logger         *slog.Logger
	Now            func() time.Time
}

// Links are the front-end paths the library puts in letters and redirects to.
// A secret is appended as "#token=...".
type Links struct{ Invite, Setup, Reset, Confirm, AfterLogin, LoginError string }

// OIDCConfig is one external identity provider.
type OIDCConfig struct {
	Name, Issuer, ClientID, ClientSecret   string
	Scopes                                 []string // default: openid profile email
	GroupsClaim, RequiredGroup, AdminGroup string   // GroupsClaim defaults to "groups"
}

type Message struct{ To, Subject, Text string }

type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Auth is the sign-in machinery of one service.
type Auth struct {
	cfg   Config
	store Store
	csrf  *http.CrossOriginProtection

	sweepMu   sync.Mutex
	lastSweep time.Time // when expired sessions were last deleted

	mux *http.ServeMux // every route under /api/auth/, see http.go

	// Guesses at passwords are limited per account and per address, see login.
	byAccount, byAddress *limiter
	// byInvite limits guesses at invite tokens per address, on /register and /invite/check.
	byInvite *limiter
	// byReset limits guesses at password reset tokens per address.
	byReset *limiter
	// verify is verifyPassword; tests replace it to count password checks.
	verify func(hash, password string) (ok, outdated bool, err error)
	// hash is hashPassword; tests replace it to count hashes.
	hash func(password string) (string, error)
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
	a := &Auth{
		cfg:       cfg,
		store:     store,
		csrf:      csrf,
		mux:       http.NewServeMux(),
		byAccount: newLimiter(cfg.Now, maxAccountAttempts, attemptWindow),
		byAddress: newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byInvite:  newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		byReset:   newLimiter(cfg.Now, maxAddressAttempts, attemptWindow),
		verify:    verifyPassword,
		hash:      hashPassword,
	}
	a.registerRoutes()
	return a, nil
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
		if o.ClientID == "" {
			return errors.New("foxauth: OIDC.ClientID is empty")
		}
		copied := *o
		if len(copied.Scopes) == 0 {
			copied.Scopes = []string{"openid", "profile", "email"}
		}
		if copied.GroupsClaim == "" {
			copied.GroupsClaim = "groups"
		}
		c.OIDC = &copied
	}

	defaultDuration(&c.SessionTTL, 90*24*time.Hour)
	defaultDuration(&c.InviteTTL, 7*24*time.Hour)
	defaultDuration(&c.ResetTTL, 24*time.Hour)
	defaultDuration(&c.ConfirmTTL, 24*time.Hour)

	defaultString(&c.Links.Invite, "/invite")
	defaultString(&c.Links.Setup, "/setup")
	defaultString(&c.Links.Reset, "/reset")
	defaultString(&c.Links.Confirm, "/confirm")
	defaultString(&c.Links.AfterLogin, "/")
	defaultString(&c.Links.LoginError, "/login")

	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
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
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && u.Hostname() == "localhost":
	default:
		return "", fmt.Errorf("foxauth: PublicURL %q must be https (http is allowed only for localhost)", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("foxauth: PublicURL %q must hold only a scheme and a host, no path", raw)
	}
	// url.Parse lower-cases the scheme; the host is lower-cased here, so the comparisons that
	// look at the scheme (secure cookies) and the origin checks see one spelling.
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

func defaultDuration(d *time.Duration, def time.Duration) {
	if *d == 0 {
		*d = def
	}
}

func defaultString(s *string, def string) {
	if *s == "" {
		*s = def
	}
}
