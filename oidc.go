package foxauth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcTimeout     = 10 * time.Second // of one request to the provider
	maxReturnLength = 2048             // of the return path, in bytes
)

// Codes of a failed sign-in through the provider, in the "error" of the login page's address.
// Two more, email_taken and invite_invalid, mean the same as everywhere else in the API, and so do
// registration_closed, too_many_attempts and internal.
const (
	oidcNoAccess            = "no_access"            // the provider knows the person, the service does not let them in
	oidcExpired             = "ceremony_expired"     // not begun in this browser, begun too long ago, or finished already
	oidcDenied              = "provider_denied"      // the provider sent an error, such as a refusal by the person
	oidcProviderError       = "provider_error"       // the provider's answer is not good
	oidcProviderUnavailable = "provider_unavailable" // the provider cannot be found
)

// oidcRefusal is why a sign-in through the provider failed, as opposed to a fault of ours: a code
// for the login page and a reason for the log, which must hold no token, code or claim.
type oidcRefusal struct{ code, reason string }

func (e *oidcRefusal) Error() string { return e.code + ": " + e.reason }

// oidcClient talks to the provider.
type oidcClient struct {
	cfg         OIDCConfig
	redirectURL string
	now         func() time.Time
	http        *http.Client

	mu      sync.Mutex
	current *discovery // under way or successful; nil before the first and after a failed one
}

// discovery is one request for the provider's addresses. The other fields may be read once done
// is closed.
type discovery struct {
	done     chan struct{}
	provider *oidc.Provider
	err      error
}

func newOIDCClient(cfg Config) *oidcClient {
	return &oidcClient{
		cfg:         *cfg.OIDC,
		redirectURL: cfg.PublicURL + apiPrefix + "/oidc/callback",
		now:         cfg.Now,
		http:        &http.Client{Timeout: oidcTimeout},
	}
}

// discover returns the provider. It is asked for its addresses on first use and not in New, so a
// service starts, and people sign in by password, while the provider is down. Whoever comes
// during a discovery waits for that one; after a failed one the next visitor tries again.
func (c *oidcClient) discover(ctx context.Context) (*oidc.Provider, error) {
	c.mu.Lock()
	d := c.current
	if d == nil {
		d = &discovery{done: make(chan struct{})}
		c.current = d
		go c.run(d)
	}
	c.mu.Unlock()

	select {
	case <-d.done:
		return d.provider, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// run does not use the context of the request that began it: others wait for the result too, and
// the provider keeps its context to fetch keys with later. The client's timeout ends it.
func (c *oidcClient) run(d *discovery) {
	ctx := oidc.ClientContext(context.Background(), c.http)
	d.provider, d.err = oidc.NewProvider(ctx, c.cfg.Issuer)
	if d.err != nil {
		c.mu.Lock()
		c.current = nil
		c.mu.Unlock()
	}
	close(d.done)
}

func (c *oidcClient) oauth(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret,
		Endpoint: p.Endpoint(), RedirectURL: c.redirectURL, Scopes: c.cfg.Scopes,
	}
}

// oidcIdentity is the person the provider vouches for.
type oidcIdentity struct {
	subject string
	claims  map[string]any // of the ID token
	groups  []string       // read only if the config names a group
}

// text returns a claim that is a string, or "".
func (id oidcIdentity) text(claim string) string {
	s, _ := id.claims[claim].(string)
	return s
}

// identify trades the code for an ID token and checks it.
func (c *oidcClient) identify(ctx context.Context, p *oidc.Provider, code string, begun oidcCeremony) (oidcIdentity, error) {
	ctx = oidc.ClientContext(ctx, c.http)
	token, err := c.oauth(p).Exchange(ctx, code, oauth2.VerifierOption(begun.Verifier))
	if err != nil {
		return oidcIdentity{}, providerError("exchange code", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return oidcIdentity{}, &oidcRefusal{oidcProviderError, "the answer has no ID token"}
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, Now: c.now}).Verify(ctx, raw)
	if err != nil {
		return oidcIdentity{}, providerError("verify ID token", err)
	}
	// The library leaves these two to us.
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(begun.Nonce)) != 1 {
		return oidcIdentity{}, &oidcRefusal{oidcProviderError, "the ID token has another nonce"}
	}
	if idToken.Subject == "" {
		return oidcIdentity{}, &oidcRefusal{oidcProviderError, "the ID token has no subject"}
	}

	id := oidcIdentity{subject: idToken.Subject}
	if err := idToken.Claims(&id.claims); err != nil {
		return oidcIdentity{}, providerError("read ID token", err)
	}
	if c.cfg.RequiredGroup != "" || c.cfg.AdminGroup != "" {
		if id.groups, err = c.groups(ctx, p, token, id); err != nil {
			return oidcIdentity{}, err
		}
	}
	return id, nil
}

// groups reads the groups from the ID token or, if it does not have the claim, from userinfo. No
// claim there either means no groups, as some providers leave out an empty list. But a request
// that failed is an error: an outage of the provider must not take anybody's role away.
func (c *oidcClient) groups(ctx context.Context, p *oidc.Provider, token *oauth2.Token, id oidcIdentity) ([]string, error) {
	if claim := id.claims[c.cfg.GroupsClaim]; claim != nil {
		return groupNames(claim), nil
	}
	if p.UserInfoEndpoint() == "" {
		return nil, nil
	}
	info, err := p.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		return nil, providerError("ask userinfo", err)
	}
	if info.Subject != id.subject { // the library does not compare them
		return nil, &oidcRefusal{oidcProviderError, "userinfo is about another subject"}
	}
	var claims map[string]any
	if err := info.Claims(&claims); err != nil {
		return nil, providerError("read userinfo", err)
	}
	return groupNames(claims[c.cfg.GroupsClaim]), nil
}

// groupNames reads a groups claim: a list of strings, or one string for one group.
func groupNames(claim any) []string {
	switch claim := claim.(type) {
	case string:
		return []string{claim}
	case []any:
		var names []string
		for _, v := range claim {
			if name, ok := v.(string); ok {
				names = append(names, name)
			}
		}
		return names
	}
	return nil
}

// providerError describes a failed step. The messages of the libraries may repeat the claims of a
// token or a whole answer of the provider, so only the parts known to be harmless are kept.
func providerError(step string, err error) *oidcRefusal {
	return &oidcRefusal{oidcProviderError, step + ": " + harmlessReason(err)}
}

func harmlessReason(err error) string {
	if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		return fmt.Sprintf("the token endpoint answered %d %.64q", refused.Response.StatusCode, refused.ErrorCode)
	}
	if network, ok := errors.AsType[*url.Error](err); ok {
		return network.Err.Error()
	}
	for _, phrase := range []string{
		"fetching keys", "failed to verify signature", "unexpected signature algorithm", "malformed jwt",
		"issued by a different provider", "expected audience", "token is expired", "before the nbf",
	} {
		if strings.Contains(err.Error(), phrase) {
			return phrase
		}
	}
	return "unexpected answer"
}

func (a *Auth) registerOIDCRoutes() {
	if a.oidc == nil {
		return // so every route is the usual 404
	}
	a.public("GET /oidc/start", a.handleStartOIDC)
	a.public("POST /oidc/start", a.handleStartOIDCWithInvite)
	a.public("GET /oidc/callback", a.handleOIDCCallback)
}

// oidcCeremony is what the service remembers while the person is at the provider.
type oidcCeremony struct {
	State      string `json:"state"`    // comes back in the callback's address
	Nonce      string `json:"nonce"`    // comes back in the ID token
	Verifier   string `json:"verifier"` // the PKCE secret, for the exchange of the code
	Return     string `json:"return"`   // where to go after the sign-in
	InviteHash []byte `json:"invite_hash,omitempty"`
}

// handleStartOIDC is a plain link on the sign-in page, so it answers with redirects only.
func (a *Auth) handleStartOIDC(w http.ResponseWriter, r *http.Request) {
	if ok, _ := a.byOIDCStart.take(addressKey(a.clientIP(r))); !ok {
		a.redirectToLogin(w, r, "too_many_attempts")
		return
	}
	authURL, err := a.beginOIDC(w, r, r.URL.Query().Get("return"), nil)
	if err != nil {
		a.redirectToLogin(w, r, a.oidcErrorCode(r, err))
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

// handleStartOIDCWithInvite takes the invite's token in the body, which keeps it out of addresses
// and logs. The front end then goes to the address in the answer. Whether the invite is good is
// decided at the end: somebody who has an account already does not need it.
func (a *Auth) handleStartOIDCWithInvite(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token, Return string }
	if !readJSON(w, r, &req) {
		return
	}
	if ok, retry := a.byOIDCStart.take(addressKey(a.clientIP(r))); !ok {
		tooManyAttempts(w, retry)
		return
	}
	authURL, err := a.beginOIDC(w, r, req.Return, inviteHash(req.Token))
	if err != nil {
		status, code := http.StatusInternalServerError, a.oidcErrorCode(r, err)
		if code == oidcProviderUnavailable {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, code)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
}

// beginOIDC stores a new ceremony and returns the address at the provider that begins it.
func (a *Auth) beginOIDC(w http.ResponseWriter, r *http.Request, returnTo string, invite []byte) (authURL string, err error) {
	provider, err := a.discoverProvider(r)
	if err != nil {
		return "", err
	}
	// Anybody can leave ceremonies behind here, so the sweep must not wait for a sign-in.
	a.sweepExpired(r.Context(), a.cfg.Now())
	c := oidcCeremony{
		State: newSecret(), Nonce: newSecret(), Verifier: oauth2.GenerateVerifier(),
		Return: a.returnPath(returnTo), InviteHash: invite,
	}
	if err := a.saveCeremony(w, r, a.oidcCookieName(), tokenOIDC, "", c); err != nil {
		return "", err
	}
	return a.oidc.oauth(provider).AuthCodeURL(c.State, oidc.Nonce(c.Nonce), oauth2.S256ChallengeOption(c.Verifier)), nil
}

func (a *Auth) discoverProvider(r *http.Request) (*oidc.Provider, error) {
	provider, err := a.oidc.discover(r.Context())
	if err != nil {
		// No token, code or claim exists yet. A proxy's error page may be long, though.
		return nil, &oidcRefusal{oidcProviderUnavailable, fmt.Sprintf("discovery: %.300s", err.Error())}
	}
	return provider, nil
}

// returnPath keeps a path within the service and turns everything else into Links.AfterLogin, or a
// link to our sign-in could send people to somebody else's site. Browsers read "//host" as
// another site, take "\" for "/" and drop control characters such as a tab.
func (a *Auth) returnPath(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || len(s) > maxReturnLength ||
		strings.Contains(s, `\`) || strings.ContainsFunc(s, unicode.IsControl) {
		return a.cfg.Links.AfterLogin
	}
	return s
}

// handleOIDCCallback is where the provider sends the browser back to. A person is looking at it,
// so every answer is a redirect.
func (a *Auth) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	var begun oidcCeremony
	_, err := a.takeCeremony(w, r, a.oidcCookieName(), tokenOIDC, &begun)

	key := addressKey(a.clientIP(r))
	if ok, _ := a.byAddress.take(key); !ok {
		a.redirectToLogin(w, r, "too_many_attempts")
		return
	}
	switch {
	case errors.Is(err, ErrUsed):
		err = &oidcRefusal{oidcExpired, "no sign-in is under way in this browser"}
	case err == nil:
		err = a.finishOIDC(w, r, begun)
	}
	if err != nil {
		code := a.oidcErrorCode(r, err)
		if code == "internal" {
			a.byAddress.giveBack(key) // a fault of ours is no guess
		}
		a.redirectToLogin(w, r, code)
		return
	}
	a.byAddress.giveBack(key)
	http.Redirect(w, r, begun.Return, http.StatusFound)
}

// finishOIDC checks what the provider sent and signs the person in. An error that is not an
// oidcRefusal is a fault of ours.
func (a *Auth) finishOIDC(w http.ResponseWriter, r *http.Request, begun oidcCeremony) error {
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(begun.State)) != 1 {
		return &oidcRefusal{oidcExpired, "the state is of another sign-in"}
	}
	if reason := q.Get("error"); reason != "" {
		return &oidcRefusal{oidcDenied, fmt.Sprintf("the provider sent %.64q", reason)}
	}
	provider, err := a.discoverProvider(r)
	if err != nil {
		return err
	}
	id, err := a.oidc.identify(r.Context(), provider, q.Get("code"), begun)
	if err != nil {
		return err
	}
	userID, err := a.oidcUser(r.Context(), id, begun.InviteHash)
	if err != nil {
		return err
	}
	// As at sign-in by password: the new session first, then the old one goes.
	switch err := a.startOIDCSession(w, r, userID, a.oidc.cfg.Issuer, id.subject); {
	case errors.Is(err, ErrNotFound):
		return &oidcRefusal{oidcNoAccess, "the account was deleted during the sign-in"}
	case err != nil:
		return fmt.Errorf("start session: %w", err)
	}
	a.endOldSession(r)
	return nil
}

// oidcErrorCode logs why a sign-in failed and returns the code for the visitor. What the provider
// does wrong is for the operator to see, what a visitor does is not worth more than a debug line.
func (a *Auth) oidcErrorCode(r *http.Request, err error) string {
	const what = "sign-in through the provider"
	refusal, ok := errors.AsType[*oidcRefusal](err)
	if !ok {
		a.logFault(r, what, err)
		return "internal"
	}
	switch refusal.code {
	case oidcProviderError, oidcProviderUnavailable:
		if r.Context().Err() == nil { // a visitor who went away is not the provider's fault
			a.cfg.Logger.WarnContext(r.Context(), "foxauth: "+what+" failed", "error", refusal.Error())
		}
	default:
		a.logRefusal(r.Context(), what, refusal)
	}
	return refusal.code
}

func (a *Auth) redirectToLogin(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, a.cfg.Links.Login+"?error="+code, http.StatusFound)
}
