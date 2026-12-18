package foxauth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const oidcTimeout = 10 * time.Second // of one request to the provider

// oidcClient talks to the provider.
type oidcClient struct {
	cfg         OIDCConfig
	redirectURL string
	now         func() time.Time
	log         *slog.Logger
	http        *http.Client

	mu      sync.Mutex
	current *discovery // under way or successful; nil before the first and after a failed one
}

// discovery is one request for the provider's addresses. The other fields may be read once done
// is closed.
type discovery struct {
	done     chan struct{}
	provider *oidcProvider
	err      error
}

// oidcProvider is what a successful discovery leaves behind. oauth is made once and kept, because
// it remembers how the provider wants the client's secret, in a header or in the body: the
// library finds out by a call that the provider may refuse.
type oidcProvider struct {
	*oidc.Provider
	oauth *oauth2.Config
}

func newOIDCClient(cfg Config) *oidcClient {
	return &oidcClient{
		cfg:         *cfg.OIDC,
		redirectURL: cfg.PublicURL + apiPrefix + "/oidc/callback",
		now:         cfg.Now,
		log:         cfg.Logger,
		http:        &http.Client{Timeout: oidcTimeout},
	}
}

// discover returns the provider. It is asked for its addresses on first use and not in New, so a
// service starts, and people sign in by password, while the provider is down. Whoever comes
// during a discovery waits for that one; after a failed one the next visitor tries again.
func (c *oidcClient) discover(ctx context.Context) (*oidcProvider, error) {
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
	p, err := oidc.NewProvider(ctx, c.cfg.Issuer)
	if err == nil {
		d.provider = &oidcProvider{p, &oauth2.Config{
			ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret,
			Endpoint: p.Endpoint(), RedirectURL: c.redirectURL, Scopes: c.cfg.Scopes,
		}}
	} else {
		d.err = err
		c.mu.Lock()
		c.current = nil
		c.mu.Unlock()
	}
	close(d.done)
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
func (c *oidcClient) identify(ctx context.Context, p *oidcProvider, code string, begun oidcCeremony) (oidcIdentity, error) {
	ctx = oidc.ClientContext(ctx, c.http)
	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(begun.Verifier))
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
func (c *oidcClient) groups(ctx context.Context, p *oidcProvider, token *oauth2.Token, id oidcIdentity) ([]string, error) {
	if claim := id.claims[c.cfg.GroupsClaim]; claim != nil {
		return groupNames(claim), nil
	}
	if p.UserInfoEndpoint() == "" {
		c.warnNoGroups(ctx)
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
	claim := claims[c.cfg.GroupsClaim]
	if claim == nil {
		c.warnNoGroups(ctx)
	}
	return groupNames(claim), nil
}

// warnNoGroups is for the operator: without a word, a missing scope looks like a service that
// lets nobody in.
func (c *oidcClient) warnNoGroups(ctx context.Context) {
	c.log.WarnContext(ctx, "foxauth: the provider sent no groups claim, so the person counts as in no group; is a scope missing?",
		"claim", c.cfg.GroupsClaim)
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

// statusAtStart finds the HTTP status in the library's error for userinfo, "503 Service
// Unavailable: " and the body.
var statusAtStart = regexp.MustCompile(`^\d{3}\b`)

func harmlessReason(err error) string {
	if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		return fmt.Sprintf("the token endpoint answered %d %.64q", refused.Response.StatusCode, refused.ErrorCode)
	}
	if network, ok := errors.AsType[*url.Error](err); ok {
		return network.Err.Error()
	}
	if status := statusAtStart.FindString(err.Error()); status != "" {
		return "answered " + status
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
