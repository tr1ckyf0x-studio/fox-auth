package foxauth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

const (
	oidcStart    = "/api/auth/oidc/start"
	oidcCallback = "/api/auth/oidc/callback"
	clientID     = "fox-den"
	clientSecret = "client-secret-long-enough-to-sign-with"
)

// person is what the provider says about somebody, besides the fields every token has.
type person map[string]any

// fakeProvider is a small OpenID Connect provider: discovery, keys, the token endpoint and
// userinfo. The page where a person signs in is the method approve. It checks what a real
// provider checks: the client, the redirect URL and PKCE.
type fakeProvider struct {
	t      *testing.T
	Issuer string
	clock  *fakeClock

	mu        sync.Mutex
	key       *ecdsa.PrivateKey
	keyID     int
	approvals map[string]approval // by code
	userinfo  map[string]any      // answer of the userinfo endpoint; nil: 500
	tamper    func(claims map[string]any)
	answer    http.HandlerFunc // replaces the token endpoint, when set
	signWith  *jose.SigningKey // signs the ID tokens instead of key, when set
	inBody    bool             // the client's secret is accepted in the body only
	down      bool             // discovery answers 503
	entered   chan struct{}    // if set, discovery says here that it was asked, and waits on it for leave

	discoveries, discovering, tokenCalls, refusedClients, userinfoCalls int
}

type approval struct {
	who              person
	nonce, challenge string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	p := &fakeProvider{t: t, approvals: map[string]approval{}}
	p.rotateKey()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.serveDiscovery)
	mux.HandleFunc("GET /keys", p.serveKeys)
	mux.HandleFunc("POST /token", p.serveToken)
	mux.HandleFunc("GET /userinfo", p.serveUserinfo)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	// Plain HTTP is allowed for the name localhost only.
	p.Issuer = strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	return p
}

// newOIDCAuth is newTestAuth with a provider.
func newOIDCAuth(t *testing.T, tweak func(*foxauth.Config)) (*testEnv, *fakeProvider) {
	t.Helper()
	p := newFakeProvider(t)
	env := newTestAuth(t, func(c *foxauth.Config) {
		p.configure(c)
		if tweak != nil {
			tweak(c)
		}
	})
	p.clock = env.Clock
	return env, p
}

func (p *fakeProvider) configure(c *foxauth.Config) {
	c.OIDC = &foxauth.OIDCConfig{Name: "Den", Issuer: p.Issuer, ClientID: clientID, ClientSecret: clientSecret}
}

// with changes the provider while its server may be answering.
func (p *fakeProvider) with(change func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change()
}

func (p *fakeProvider) rotateKey() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	p.with(func() { p.key, p.keyID = key, p.keyID+1 })
}

// foreignKey is a key of somebody else under the name of the provider's own.
func (p *fakeProvider) foreignKey() *jose.SigningKey {
	return &jose.SigningKey{Algorithm: jose.ES256, Key: p.jwk(newFakeProvider(p.t).key)}
}

// sharedKey signs with the client's secret, which is no proof: the service knows it as well.
func sharedKey() *jose.SigningKey {
	return &jose.SigningKey{Algorithm: jose.HS256, Key: []byte(clientSecret)}
}

func (p *fakeProvider) jwk(key any) jose.JSONWebKey {
	return jose.JSONWebKey{Key: key, KeyID: fmt.Sprint(p.keyID), Algorithm: "ES256", Use: "sig"}
}

func answerJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (p *fakeProvider) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.discoveries++
	p.discovering++
	if p.discovering > 1 {
		p.t.Error("two discoveries at a time")
	}
	down, entered := p.down, p.entered
	p.mu.Unlock()
	defer p.with(func() { p.discovering-- })
	if entered != nil {
		entered <- struct{}{}
		<-entered
	}
	if down {
		http.Error(w, "starting up", http.StatusServiceUnavailable)
		return
	}
	answerJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.Issuer,
		"authorization_endpoint":                p.Issuer + "/authorize",
		"token_endpoint":                        p.Issuer + "/token",
		"jwks_uri":                              p.Issuer + "/keys",
		"userinfo_endpoint":                     p.Issuer + "/userinfo",
		"id_token_signing_alg_values_supported": []string{"ES256"},
	})
}

func (p *fakeProvider) serveKeys(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	answerJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{p.jwk(p.key.Public())}})
}

func (p *fakeProvider) serveToken(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenCalls++
	if p.answer != nil {
		p.answer(w, r)
		return
	}
	id, secret, _ := r.BasicAuth()
	if p.inBody {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id != clientID || secret != clientSecret {
		p.refusedClients++
		answerJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.FormValue("code")
	a, known := p.approvals[code]
	delete(p.approvals, code)
	sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
	switch {
	case !known, r.FormValue("grant_type") != "authorization_code",
		r.FormValue("redirect_uri") != "http://localhost"+oidcCallback,
		base64.RawURLEncoding.EncodeToString(sum[:]) != a.challenge:
		answerJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid_grant", "error_description": "no such code " + code,
		})
	default:
		claims := map[string]any{
			"iss": p.Issuer, "aud": clientID, "nonce": a.nonce,
			"iat": p.clock.Now().Unix(), "exp": p.clock.Now().Add(5 * time.Minute).Unix(),
		}
		maps.Copy(claims, a.who)
		if p.tamper != nil {
			p.tamper(claims)
		}
		answerJSON(w, http.StatusOK, map[string]any{
			"access_token": "access-token", "token_type": "Bearer", "expires_in": 300, "id_token": p.sign(claims),
		})
	}
}

func (p *fakeProvider) sign(claims map[string]any) string {
	key := jose.SigningKey{Algorithm: jose.ES256, Key: p.jwk(p.key)}
	if p.signWith != nil {
		key = *p.signWith
	}
	signer, err := jose.NewSigner(key, nil)
	if err != nil {
		p.t.Error(err)
		return ""
	}
	payload, _ := json.Marshal(claims)
	signed, err := signer.Sign(payload)
	if err != nil {
		p.t.Error(err)
		return ""
	}
	token, _ := signed.CompactSerialize()
	return token
}

func (p *fakeProvider) serveUserinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.userinfoCalls++
	if r.Header.Get("Authorization") != "Bearer access-token" || p.userinfo == nil {
		answerJSON(w, http.StatusInternalServerError, map[string]string{"error": "no userinfo"})
		return
	}
	answerJSON(w, http.StatusOK, p.userinfo)
}

// approve is the person signing in at the provider and agreeing. It returns where the provider
// sends the browser: the path and query of the callback.
func (p *fakeProvider) approve(authURL string, who person) string {
	p.t.Helper()
	u := mustURL(p.t, authURL)
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != p.Issuer+"/authorize" || q.Get("client_id") != clientID ||
		q.Get("response_type") != "code" || q.Get("redirect_uri") != "http://localhost"+oidcCallback {
		p.t.Fatalf("bad authorization request %s", authURL)
	}
	code := "code-" + foxauth.NewSecret()
	p.with(func() { p.approvals[code] = approval{who, q.Get("nonce"), q.Get("code_challenge")} })
	return oidcCallback + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

// visit opens a page without following a redirect and returns where it leads.
func (e *testEnv) visit(path string) (status int, location string) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, e.Server.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	client := *e.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

// wantRedirect opens path and checks that it leads to want.
func (e *testEnv) wantRedirect(path, want string) {
	e.t.Helper()
	if status, location := e.visit(path); status != http.StatusFound || location != want {
		e.t.Fatalf("%.40s... answered %d to %q, want %q", path, status, location, want)
	}
}

// beginOIDC starts a sign-in and returns the address at the provider.
func (e *testEnv) beginOIDC(returnTo string) string {
	e.t.Helper()
	path := oidcStart
	if returnTo != "" {
		path += "?return=" + url.QueryEscape(returnTo)
	}
	status, location := e.visit(path)
	if status != http.StatusFound || !strings.Contains(location, "/authorize?") {
		e.t.Fatalf("start answered %d to %q", status, location)
	}
	return location
}

// beginWithInvite starts a sign-in that brings an invite.
func (e *testEnv) beginWithInvite(token string) string {
	e.t.Helper()
	status, body, _ := e.postJSON(oidcStart, map[string]string{"token": token, "return": "/welcome"})
	var v struct{ URL string }
	if err := json.Unmarshal([]byte(body), &v); status != http.StatusOK || err != nil || v.URL == "" {
		e.t.Fatalf("start answered %d %s", status, body)
	}
	return v.URL
}

// oidcLogin signs who in through the provider and returns where the browser ends up.
func (e *testEnv) oidcLogin(p *fakeProvider, who person) string {
	e.t.Helper()
	status, location := e.visit(p.approve(e.beginOIDC(""), who))
	if status != http.StatusFound {
		e.t.Fatalf("callback answered %d", status)
	}
	return location
}

// wantOIDC signs who in on a fresh browser and returns the account.
func (e *testEnv) wantOIDC(p *fakeProvider, who person) foxauth.User {
	e.t.Helper()
	browser := e.Browser()
	if location := browser.oidcLogin(p, who); location != "/" {
		e.t.Fatalf("sign-in of %v led to %q", who["sub"], location)
	}
	browser.wantMe(http.StatusOK)
	u, err := e.Store.UserByIdentity(e.t.Context(), p.Issuer, who["sub"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// wantOIDCRefused signs who in on a fresh browser and expects the login page with the code.
func (e *testEnv) wantOIDCRefused(p *fakeProvider, who person, code string) {
	e.t.Helper()
	browser := e.Browser()
	if location := browser.oidcLogin(p, who); location != "/login?error="+code {
		e.t.Fatalf("sign-in of %v led to %q, want the error %s", who["sub"], location, code)
	}
	browser.wantMe(http.StatusUnauthorized)
}
