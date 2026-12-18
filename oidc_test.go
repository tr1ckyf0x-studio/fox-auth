package foxauth_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// openOIDC lets any new identity in. The mailer stays, as a service with letters has it.
func openOIDC(c *foxauth.Config) { c.Registration = foxauth.Open }

func withoutMailer(c *foxauth.Config) { c.Mailer = nil }

// all applies several tweaks of the config.
func all(tweaks ...func(*foxauth.Config)) func(*foxauth.Config) {
	return func(c *foxauth.Config) {
		for _, tweak := range tweaks {
			tweak(c)
		}
	}
}

func withGroups(required, admin string) func(*foxauth.Config) {
	return func(c *foxauth.Config) { c.OIDC.RequiredGroup, c.OIDC.AdminGroup = required, admin }
}

func otto() person {
	return person{
		"sub": "sub-1", "preferred_username": "otto", "name": " Otto Fox ",
		"email": "Otto@Example.com", "email_verified": true,
	}
}

// but returns who with some claims changed; nil takes a claim away.
func (who person) but(changes person) person {
	for k, v := range changes {
		if v == nil {
			delete(who, k)
		} else {
			who[k] = v
		}
	}
	return who
}

func TestOIDCRoundTrip(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	if location := env.oidcLogin(p, otto()); location != "/" {
		t.Fatalf("led to %q", location)
	}
	var me struct {
		ID, Username, Email, Role string
		EmailConfirmed            bool   `json:"email_confirmed"`
		DisplayName               string `json:"display_name"`
		HasPassword               bool   `json:"has_password"`
	}
	_, body := env.Get("/api/auth/me")
	if err := json.Unmarshal([]byte(body), &me); err != nil {
		t.Fatal(err)
	}
	if me.Username != "otto" || me.Email != "otto@example.com" || !me.EmailConfirmed || me.DisplayName != "Otto Fox" || me.Role != "user" || me.HasPassword {
		t.Errorf("me = %+v", me)
	}
	env.wantNoLetters()

	// Later sign-ins find the same account. What the provider says about the person is read only once.
	again := env.wantOIDC(p, otto().but(person{"preferred_username": "wolf", "name": "Wolf", "email": "wolf@example.com"}))
	if again.ID != me.ID || again.Username != "otto" || again.DisplayName != "Otto Fox" || again.Email != "otto@example.com" {
		t.Errorf("second sign-in: %+v", again)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 1 {
		t.Errorf("%d users", n)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?`, me.ID); n != 2 {
		t.Errorf("%d sessions, want 2", n)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 0 {
		t.Errorf("%d ceremonies left", n)
	}
}

func TestOIDCAuthorizationRequest(t *testing.T) {
	env, p := newOIDCAuth(t, func(c *foxauth.Config) { c.OIDC.Scopes = []string{"openid", "groups"} })
	first, second := mustURL(t, env.beginOIDC("")).Query(), mustURL(t, env.beginOIDC("")).Query()
	if first.Get("code_challenge_method") != "S256" || len(first.Get("code_challenge")) != 43 {
		t.Errorf("PKCE: %v", first)
	}
	if first.Get("scope") != "openid groups" {
		t.Errorf("scope %q", first.Get("scope"))
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if len(first.Get(name)) != 43 || first.Get(name) == second.Get(name) {
			t.Errorf("%s = %q, then %q", name, first.Get(name), second.Get(name))
		}
	}
	if p.discoveries != 1 {
		t.Errorf("%d discoveries, want one for both", p.discoveries)
	}
}

func TestOIDCChecks(t *testing.T) {
	replaceQuery := func(name, value string) func(string) string {
		return func(callback string) string {
			path, query, _ := strings.Cut(callback, "?")
			q, _ := url.ParseQuery(query)
			q.Set(name, value)
			return path + "?" + q.Encode()
		}
	}
	for name, c := range map[string]struct {
		callback func(string) string
		tamper   func(env *testEnv, claims map[string]any)
		before   func(env *testEnv, p *fakeProvider)
		code     string
	}{
		"wrong state":    {callback: replaceQuery("state", "another"), code: "ceremony_expired"},
		"no state":       {callback: replaceQuery("state", ""), code: "ceremony_expired"},
		"unknown code":   {callback: replaceQuery("code", "another"), code: "provider_error"},
		"no code":        {callback: replaceQuery("code", ""), code: "provider_error"},
		"wrong nonce":    {tamper: func(_ *testEnv, c map[string]any) { c["nonce"] = "another" }, code: "provider_error"},
		"no nonce":       {tamper: func(_ *testEnv, c map[string]any) { delete(c, "nonce") }, code: "provider_error"},
		"wrong audience": {tamper: func(_ *testEnv, c map[string]any) { c["aud"] = "another" }, code: "provider_error"},
		"wrong issuer":   {tamper: func(_ *testEnv, c map[string]any) { c["iss"] = "https://evil.example" }, code: "provider_error"},
		"no subject":     {tamper: func(_ *testEnv, c map[string]any) { delete(c, "sub") }, code: "provider_error"},
		"expired token": {tamper: func(env *testEnv, c map[string]any) {
			c["exp"] = env.Clock.Now().Add(-time.Second).Unix()
		}, code: "provider_error"},
		// Everything in these two tokens is right except the signature.
		"foreign key": {before: func(_ *testEnv, p *fakeProvider) { p.signWith = p.foreignKey() }, code: "provider_error"},
		"shared key":  {before: func(_ *testEnv, p *fakeProvider) { p.signWith = sharedKey() }, code: "provider_error"},
		"no ID token": {before: func(_ *testEnv, p *fakeProvider) {
			p.answer = func(w http.ResponseWriter, r *http.Request) {
				answerJSON(w, http.StatusOK, map[string]string{"access_token": "a", "token_type": "Bearer"})
			}
		}, code: "provider_error"},
		"ceremony too old": {before: func(env *testEnv, _ *fakeProvider) { env.Clock.Advance(10 * time.Minute) }, code: "ceremony_expired"},
	} {
		t.Run(name, func(t *testing.T) {
			env, p := newOIDCAuth(t, openOIDC)
			callback := p.approve(env.beginOIDC(""), otto())
			if c.callback != nil {
				callback = c.callback(callback)
			}
			if c.tamper != nil {
				p.tamper = func(claims map[string]any) { c.tamper(env, claims) }
			}
			if c.before != nil {
				c.before(env, p)
			}
			env.wantRedirect(callback, "/login?error="+c.code)
			env.wantMe(http.StatusUnauthorized)
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 {
				t.Errorf("%d users", n)
			}
			if c.code == "ceremony_expired" && p.tokenCalls != 0 {
				t.Error("the provider was asked although the state was wrong")
			}
		})
	}
}

func (e *testEnv) oidcSecret() string {
	e.t.Helper()
	for _, c := range e.Client.Jar.Cookies(mustURL(e.t, e.Server.URL)) {
		if c.Name == "foxauth-oidc" {
			return c.Value
		}
	}
	e.t.Fatal("no ceremony cookie")
	return ""
}

// A callback works once, whether it succeeded or failed, and only in the browser that began.
func TestOIDCCallbackIsSingleUse(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	for _, first := range []string{"/", "/login?error=ceremony_expired"} {
		callback := p.approve(env.beginOIDC(""), otto())
		secret := env.oidcSecret()
		used := callback
		if first != "/" {
			used += "x" // the state is wrong
		}
		env.Browser().wantRedirect(callback, "/login?error=ceremony_expired")
		env.wantRedirect(used, first)
		env.wantRedirect(callback, "/login?error=ceremony_expired") // without the cookie
		env.Client.Jar.SetCookies(mustURL(t, env.Server.URL), []*http.Cookie{{Name: "foxauth-oidc", Value: secret, Path: "/"}})
		env.wantRedirect(callback, "/login?error=ceremony_expired")
	}
}

func TestOIDCCookie(t *testing.T) {
	p := newFakeProvider(t)
	for _, tc := range []struct {
		publicURL, name string
		secure          bool
	}{
		{"https://example.com", "__Host-foxauth-oidc", true},
		{"http://localhost", "foxauth-oidc", false},
	} {
		t.Run(tc.publicURL, func(t *testing.T) {
			env := newTestAuth(t, func(c *foxauth.Config) { p.configure(c); c.PublicURL = tc.publicURL })
			get := func(path string, cookies ...*http.Cookie) (*http.Cookie, *url.URL) {
				t.Helper()
				req := httptest.NewRequest(http.MethodGet, path, nil)
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				env.Auth.Handler().ServeHTTP(rec, req)
				set := rec.Result().Cookies()
				if len(set) != 1 || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s answered %v", path, rec.Header())
				}
				c := set[0]
				if c.Name != tc.name || !c.HttpOnly || c.Secure != tc.secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
					t.Errorf("%s set %+v", path, c)
				}
				return c, mustURL(t, rec.Header().Get("Location"))
			}
			begun, to := get(oidcStart)
			if begun.Value == "" || begun.MaxAge != 600 {
				t.Errorf("start set %+v", begun)
			}
			if got := to.Query().Get("redirect_uri"); got != tc.publicURL+oidcCallback {
				t.Errorf("redirect_uri = %q", got)
			}
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens WHERE kind = 'oidc' AND token_hash = ?`, foxauth.HashSecret(begun.Value)); n != 1 {
				t.Error("the state is not stored under the hash of the cookie's secret")
			}
			if c, _ := get(oidcCallback, begun); c.Value != "" || c.MaxAge != -1 {
				t.Errorf("the callback did not clear the cookie: %+v", c)
			}
		})
	}
}

// A ceremony of one kind must not finish another.
func TestOIDCStateIsNoPasskeyState(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.beginPasskeyLogin()
	callback := p.approve(env.beginOIDC(""), otto())
	env.Client.Jar.SetCookies(mustURL(t, env.Server.URL), []*http.Cookie{{Name: "foxauth-oidc", Value: env.ceremonySecret(), Path: "/"}})
	env.wantRedirect(callback, "/login?error=ceremony_expired")
}

func TestOIDCRoutesWithoutAProvider(t *testing.T) {
	env := newTestAuth(t, nil)
	for _, r := range [][2]string{{"GET", oidcStart}, {"POST", oidcStart}, {"GET", oidcCallback}} {
		status, body, _ := env.Send(r[0], r[1], "{}")
		wantError(t, status, body, http.StatusNotFound, "not_found")
	}
}

func TestOIDCReturnPath(t *testing.T) {
	env, p := newOIDCAuth(t, all(openOIDC, func(c *foxauth.Config) { c.Links.AfterLogin = "/home" }))
	long := "/" + strings.Repeat("a", 2047)
	for given, want := range map[string]string{
		"/library?page=2&q=a%20b#top": "/library?page=2&q=a%20b#top",
		"/":                           "/",
		long:                          long,
		long + "a":                    "/home",
		"":                            "/home",
		"library":                     "/home",
		"//evil.example":              "/home",
		`/\evil.example`:              "/home",
		`\/evil.example`:              "/home",
		"https://evil.example":        "/home",
		"javascript:alert(1)":         "/home",
		"/a\\b":                       "/home",
		"/\t/evil.example":            "/home",
		"/a\r\nSet-Cookie: a=b":       "/home",
		" /library":                   "/home",
	} {
		env.Clock.Advance(time.Minute) // starts have a limit
		env.wantRedirect(p.approve(env.beginOIDC(given), otto()), want)

		status, body, _ := env.postJSON(oidcStart, map[string]string{"return": given})
		var v struct{ URL string }
		if err := json.Unmarshal([]byte(body), &v); status != http.StatusOK || err != nil {
			t.Fatalf("%q: %d %s", given, status, body)
		}
		env.wantRedirect(p.approve(v.URL, otto()), want)
	}
}

func TestOIDCProviderSaysNo(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	state := mustURL(t, env.beginOIDC("")).Query().Get("state")
	env.wantRedirect(oidcCallback+"?error=access_denied&state="+state, "/login?error=provider_denied")
	if p.tokenCalls != 0 {
		t.Error("the token endpoint was called")
	}
	// Without the right state it is not even the provider's word.
	env.beginOIDC("")
	env.wantRedirect(oidcCallback+"?error=access_denied", "/login?error=ceremony_expired")
}

// A service must start while its provider is down, and recover without a restart.
func TestOIDCProviderDown(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.AddPasswordUser("fox", "")
	p.down = true
	env.wantRedirect(oidcStart, "/login?error=provider_unavailable")
	status, body, _ := env.postJSON(oidcStart, map[string]string{})
	wantError(t, status, body, http.StatusServiceUnavailable, "provider_unavailable")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 0 {
		t.Errorf("%d ceremonies stored for nothing", n)
	}
	env.SignIn("fox")
	p.with(func() { p.down = false })
	env.wantOIDC(p, otto())
	if p.discoveries != 3 {
		t.Errorf("%d discoveries, want 3", p.discoveries)
	}
}

func TestOIDCDiscoveryRunsOnceAtATime(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	parallel := func() { // the provider itself complains about two at a time
		var wg sync.WaitGroup
		for range 8 {
			browser := env.Browser()
			wg.Go(func() { browser.visit(oidcStart) })
		}
		wg.Wait()
	}
	p.down = true
	parallel()
	p.with(func() { p.down, p.discoveries = false, 0 })
	parallel()
	if p.discoveries != 1 {
		t.Errorf("%d successful discoveries", p.discoveries)
	}
}

// The visitor whose request began the discovery goes away. It must go on for everybody else.
func TestOIDCDiscoveryOutlivesTheRequest(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	asked := make(chan struct{})
	p.entered = asked
	ctx, cancel := context.WithCancel(t.Context())
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		env.Auth.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, oidcStart, nil))
	}()
	select {
	case <-asked:
	case <-answered:
		t.Fatal("answered without asking the provider")
	}
	cancel()
	<-answered
	p.with(func() { p.entered = nil })
	asked <- struct{}{}
	env.wantOIDC(p, otto())
	if p.discoveries != 1 {
		t.Errorf("%d discoveries, want the first to be used", p.discoveries)
	}
}

func TestOIDCKeyRotation(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.wantOIDC(p, otto())
	p.rotateKey()
	env.wantOIDC(p, otto())
}

// Some providers take the client's secret in the body only. The library finds that out by a refused
// call, which must not happen at every sign-in: to a provider it looks like an attack.
func TestOIDCSecretInTheBody(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	p.inBody = true
	for range 3 {
		env.wantOIDC(p, otto())
	}
	if p.refusedClients != 1 {
		t.Errorf("%d refused calls over 3 sign-ins, want 1", p.refusedClients)
	}
}

func TestOIDCHTTPTimeout(t *testing.T) {
	env, _ := newOIDCAuth(t, nil)
	if got := env.Auth.OIDCTimeout(); got != 10*time.Second {
		t.Errorf("timeout %v", got)
	}
}

func TestOIDCGroups(t *testing.T) {
	for _, mode := range []foxauth.Registration{foxauth.Closed, foxauth.InviteOnly, foxauth.Open} {
		t.Run(string(mode), func(t *testing.T) {
			env, p := newOIDCAuth(t, all(withMode(mode), withGroups("den", "")))
			p.userinfo = map[string]any{"sub": "sub-1"}
			env.wantOIDCRefused(p, otto(), "no_access")
			env.wantOIDCRefused(p, otto().but(person{"groups": []string{"denmark", "Den"}}), "no_access")
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 {
				t.Fatalf("%d users", n)
			}
			member := env.wantOIDC(p, otto().but(person{"groups": []string{"cats", "den"}}))
			env.wantOIDCRefused(p, otto().but(person{"groups": []string{"cats"}}), "no_access") // removed since
			if again := env.wantOIDC(p, otto().but(person{"groups": "den"})); again.ID != member.ID {
				t.Error("another account")
			}
		})
	}
}

func TestOIDCInviteDoesNotReplaceTheGroup(t *testing.T) {
	env, p := newOIDCAuth(t, all(withMode(foxauth.InviteOnly), withGroups("den", "")))
	_, token := env.newInvite(foxauth.NewInvite{})
	stranger := otto().but(person{"groups": []string{}})
	env.wantRedirect(p.approve(env.beginWithInvite(token), stranger), "/login?error=no_access")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != 0 {
		t.Error("the invite was spent")
	}
}

func TestOIDCGroupsFromUserinfo(t *testing.T) {
	env, p := newOIDCAuth(t, func(c *foxauth.Config) {
		c.OIDC.GroupsClaim, c.OIDC.RequiredGroup, c.OIDC.AdminGroup = "roles", "den", "boss"
	})
	p.userinfo = map[string]any{"sub": "sub-1", "roles": []string{"den", "boss"}}
	if u := env.wantOIDC(p, otto()); u.Role != foxauth.RoleAdmin {
		t.Errorf("role %q", u.Role)
	}
	// The ID token goes first, also when it says "none".
	calls := p.userinfoCalls
	env.wantOIDCRefused(p, otto().but(person{"roles": []string{}}), "no_access")
	if p.userinfoCalls != calls {
		t.Error("userinfo was asked although the ID token had the claim")
	}
	env.wantOIDC(p, otto()) // an admin again
	p.userinfo = map[string]any{"sub": "another", "roles": []string{"den"}}
	env.wantOIDCRefused(p, otto(), "provider_error")
	// An answer that did not come is not "no groups": nobody may lose a role or a session by it.
	p.userinfo = nil
	env.wantOIDCRefused(p, otto(), "provider_error")
	if u, err := env.Store.UserByIdentity(t.Context(), p.Issuer, "sub-1"); err != nil || u.Role != foxauth.RoleAdmin {
		t.Errorf("role %q, %v", u.Role, err)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 1 {
		t.Errorf("%d sessions, want the one since the last change of groups", n)
	}
}

func TestOIDCAsksUserinfoOnlyForGroups(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.wantOIDC(p, otto())
	if p.userinfoCalls != 0 {
		t.Error("userinfo was asked although no group matters")
	}
}

func TestOIDCRoleFollowsGroup(t *testing.T) {
	env, p := newOIDCAuth(t, all(openOIDC, withGroups("", "boss")))
	in, out := person{"groups": []string{"boss"}}, person{"groups": []string{"den"}}
	for _, c := range []struct {
		groups person
		role   foxauth.Role
	}{{in, "admin"}, {out, "user"}, {in, "admin"}} { // the last admin too: the provider's word wins
		if u := env.wantOIDC(p, otto().but(c.groups)); u.Role != c.role {
			t.Errorf("groups %v gave %q", c.groups, u.Role)
		}
	}
}

// Somebody whom the provider takes out of the group loses everything at the next sign-in that says
// so, not only that sign-in: the role, and the sessions open elsewhere.
func TestOIDCLeavingTheGroupEndsEverything(t *testing.T) {
	for _, adminGroup := range []string{"boss", ""} {
		for name, c := range map[string]struct {
			groups   person
			admitted bool
		}{
			"no groups claim":     {person{"groups": nil}, false},
			"no groups at all":    {person{"groups": []string{}}, false},
			"admin group only":    {person{"groups": []string{"boss"}}, false},
			"required group only": {person{"groups": []string{"den"}}, true},
		} {
			t.Run(fmt.Sprintf("%s, AdminGroup %q", name, adminGroup), func(t *testing.T) {
				env, p := newOIDCAuth(t, withGroups("den", adminGroup))
				p.userinfo = map[string]any{"sub": "sub-1"}
				env.AddPasswordUser("cat", "")
				bystander := env.Browser()
				bystander.SignIn("cat")
				laptop := env.Browser()
				if location := laptop.oidcLogin(p, otto().but(person{"groups": []string{"den", "boss"}})); location != "/" {
					t.Fatalf("led to %q", location)
				}
				u, err := env.Store.UserByIdentity(t.Context(), p.Issuer, "sub-1")
				if err != nil {
					t.Fatal(err)
				}
				if err := env.Store.SyncRole(t.Context(), u.ID, foxauth.RoleAdmin); err != nil { // the last one, too
					t.Fatal(err)
				}

				phone, want, status := env.Browser(), "/login?error=no_access", http.StatusUnauthorized
				if c.admitted {
					want, status = "/", http.StatusOK
				}
				if location := phone.oidcLogin(p, otto().but(c.groups)); location != want {
					t.Fatalf("led to %q, want %q", location, want)
				}
				phone.wantMe(status)
				laptop.wantMe(status)
				bystander.wantMe(http.StatusOK)

				role := foxauth.RoleAdmin
				if adminGroup != "" {
					role = foxauth.RoleUser
				}
				if u, err = env.Store.UserByID(t.Context(), u.ID); err != nil || u.Role != role {
					t.Errorf("stored role %q, %v, want %q", u.Role, err, role)
				}
			})
		}
	}
}

// The cookie goes with the session, but only if the session was of the account that is shut out.
func TestOIDCLeavingTheGroupInTheSameBrowser(t *testing.T) {
	env, p := newOIDCAuth(t, withGroups("den", ""))
	hasCookie := func() bool {
		for _, c := range env.Client.Jar.Cookies(mustURL(t, env.Server.URL)) {
			if c.Name == "foxauth" {
				return true
			}
		}
		return false
	}
	in, out := otto().but(person{"groups": "den"}), otto().but(person{"groups": "cats"})
	env.oidcLogin(p, in)
	env.wantMe(http.StatusOK)
	if location := env.oidcLogin(p, out); location != "/login?error=no_access" || hasCookie() {
		t.Errorf("led to %q, cookie kept: %v", location, hasCookie())
	}

	env.AddPasswordUser("cat", "")
	env.SignIn("cat")
	if location := env.oidcLogin(p, out); location != "/login?error=no_access" || !hasCookie() {
		t.Errorf("led to %q, cookie kept: %v", location, hasCookie())
	}
	env.wantMe(http.StatusOK)
}

func TestOIDCShutOutFaultIsInternal(t *testing.T) {
	env, p := newOIDCAuth(t, withGroups("den", "boss"))
	u := env.wantOIDC(p, otto().but(person{"groups": []string{"den", "boss"}}))
	env.Exec(`CREATE TRIGGER no_less BEFORE UPDATE ON auth_users BEGIN SELECT RAISE(ABORT, 'full'); END`)
	env.wantOIDCRefused(p, otto().but(person{"groups": "cats"}), "internal")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?`, u.ID); n != 1 {
		t.Errorf("%d sessions: half of the change was kept", n)
	}
}

func TestOIDCRoleIsLeftAloneWithoutAdminGroup(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	who := otto().but(person{"groups": []string{"admin"}})
	u := env.wantOIDC(p, who)
	if u.Role != foxauth.RoleUser {
		t.Errorf("new account has role %q", u.Role)
	}
	if err := env.Store.SetRole(t.Context(), u.ID, foxauth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if u := env.wantOIDC(p, who); u.Role != foxauth.RoleAdmin {
		t.Errorf("the sign-in changed the role to %q", u.Role)
	}
}

func TestOIDCModes(t *testing.T) {
	for mode, code := range map[foxauth.Registration]string{
		foxauth.Closed:     "registration_closed",
		foxauth.InviteOnly: "no_access",
	} {
		t.Run(string(mode), func(t *testing.T) {
			env, p := newOIDCAuth(t, withMode(mode))
			env.wantOIDCRefused(p, otto(), code)
			// A known identity signs in whatever the mode.
			_, err := env.Store.Register(t.Context(), foxauth.NewUser{
				User: foxauth.User{ID: "u1", Username: "fox", Role: "user", CreatedAt: env.Clock.Now()}, Issuer: p.Issuer, Subject: "sub-1",
			}, nil, foxauth.SignInWays{})
			if err != nil {
				t.Fatal(err)
			}
			if u := env.wantOIDC(p, otto()); u.ID != "u1" {
				t.Errorf("signed in as %q", u.ID)
			}
		})
	}
}

func TestOIDCInvite(t *testing.T) {
	var data []string
	var roles []foxauth.Role
	opts := sqlite.Options{OnRegister: func(_ context.Context, _ *sql.Tx, u foxauth.User, d json.RawMessage) error {
		data, roles = append(data, string(d)), append(roles, u.Role)
		return nil
	}}
	p := newFakeProvider(t)
	env := newTestAuthWith(t, func(c *foxauth.Config) { p.configure(c); c.Registration = foxauth.InviteOnly }, opts, "&_txlock=immediate")
	p.clock = env.Clock

	inv, token := env.newInvite(foxauth.NewInvite{Role: foxauth.RoleAdmin, Data: json.RawMessage(`{"team":"red"}`)})
	env.wantRedirect(p.approve(env.beginWithInvite(token), otto()), "/welcome")
	u, err := env.Store.UserByIdentity(t.Context(), p.Issuer, "sub-1")
	if err != nil || u.Role != foxauth.RoleAdmin {
		t.Fatalf("user = %+v, %v", u, err)
	}
	if len(data) != 1 || data[0] != `{"team":"red"}` || roles[0] != foxauth.RoleAdmin {
		t.Errorf("OnRegister got %q, %q", data, roles)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE id = ? AND used_by = ?`, inv.ID, u.ID); n != 1 {
		t.Error("the invite is not marked as used by the account")
	}

	// Used, unknown, expired.
	other := otto().but(person{"sub": "sub-2"})
	env.wantRedirect(p.approve(env.Browser().beginWithInvite(token), other), "/login?error=ceremony_expired") // another browser's
	for _, bad := range []string{token, "nonsense"} {
		env.wantRedirect(p.approve(env.beginWithInvite(bad), other), "/login?error=invite_invalid")
	}
	_, fresh := env.newInvite(foxauth.NewInvite{})
	env.Clock.Advance(8 * 24 * time.Hour)
	env.wantRedirect(p.approve(env.beginWithInvite(fresh), other), "/login?error=invite_invalid")

	// Somebody with an account just signs in, and the invite stays for another.
	_, fresh = env.newInvite(foxauth.NewInvite{})
	env.wantRedirect(p.approve(env.beginWithInvite(fresh), otto()), "/welcome")
	env.wantRedirect(p.approve(env.beginWithInvite(fresh), other), "/welcome")
	if len(data) != 2 {
		t.Errorf("%d registrations", len(data))
	}
}

// The whole way out: the provider demotes an admin, and an invite they made earlier lets nobody in.
func TestOIDCAdminInviteOfAShutOutAdmin(t *testing.T) {
	env, p := newOIDCAuth(t, all(withMode(foxauth.InviteOnly), withGroups("den", "boss"), withoutMailer))
	u := env.wantOIDC(p, otto().but(person{"groups": []string{"den", "boss"}}))
	_, link, err := env.Auth.CreateInvite(t.Context(), u, foxauth.NewInvite{Role: foxauth.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	env.wantOIDCRefused(p, otto().but(person{"groups": []string{}}), "no_access")
	status, body, _ := env.Register(reg(tokenOf(t, link), "back"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	other := otto().but(person{"sub": "sub-2", "groups": []string{"den"}})
	env.wantRedirect(p.approve(env.beginWithInvite(tokenOf(t, link)), other), "/login?error=invite_invalid")
}

func TestOIDCInviteIsNeverStoredInTheClear(t *testing.T) {
	env, _ := newOIDCAuth(t, withMode(foxauth.InviteOnly))
	_, token := env.newInvite(foxauth.NewInvite{})
	env.beginWithInvite(token)
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens WHERE instr(data, ?) > 0`, token); n != 0 {
		t.Error("the ceremony holds the invite's token")
	}
}

// In Closed mode only the setup link gets in, as on the registration page.
func TestOIDCSetupLink(t *testing.T) {
	env, p := newOIDCAuth(t, nil)
	_, token := env.newInvite(foxauth.NewInvite{})
	env.wantRedirect(p.approve(env.beginWithInvite(token), otto()), "/login?error=registration_closed")
	link, err := env.Auth.SetupLink(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	env.wantRedirect(p.approve(env.beginWithInvite(tokenOf(t, link)), otto()), "/welcome")
	if u, err := env.Store.UserByIdentity(t.Context(), p.Issuer, "sub-1"); err != nil || u.Role != foxauth.RoleAdmin {
		t.Errorf("user = %+v, %v", u, err)
	}
}

// A member needs no invite, so one that the mode does not accept is no obstacle. One that it
// accepts is claimed like any other, and then it must be good.
func TestOIDCMemberWithInvite(t *testing.T) {
	member := func(sub string) person {
		return otto().but(person{"sub": sub, "groups": []string{"den"}})
	}
	env, p := newOIDCAuth(t, withGroups("den", ""))
	_, token := env.newInvite(foxauth.NewInvite{Role: foxauth.RoleAdmin})
	env.wantRedirect(p.approve(env.beginWithInvite(token), member("sub-1")), "/welcome")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != 0 {
		t.Error("Closed mode spent an invite")
	}

	env, p = newOIDCAuth(t, all(withMode(foxauth.InviteOnly), withGroups("den", "")))
	_, token = env.newInvite(foxauth.NewInvite{Role: foxauth.RoleAdmin})
	env.wantRedirect(p.approve(env.beginWithInvite(token), member("sub-1")), "/welcome")
	if u, err := env.Store.UserByIdentity(t.Context(), p.Issuer, "sub-1"); err != nil || u.Role != foxauth.RoleAdmin {
		t.Errorf("user = %+v, %v", u, err)
	}
	env.wantRedirect(p.approve(env.beginWithInvite(token), member("sub-2")), "/login?error=invite_invalid")
}

func TestOIDCGroupWinsOverTheInvitesRole(t *testing.T) {
	var seen []foxauth.Role
	opts := sqlite.Options{OnRegister: func(_ context.Context, _ *sql.Tx, u foxauth.User, _ json.RawMessage) error {
		seen = append(seen, u.Role)
		return nil
	}}
	p := newFakeProvider(t)
	env := newTestAuthWith(t, func(c *foxauth.Config) {
		p.configure(c)
		c.Registration, c.OIDC.AdminGroup = foxauth.InviteOnly, "boss"
	}, opts, "&_txlock=immediate")
	p.clock = env.Clock
	for i, c := range []struct {
		invited, want foxauth.Role
		group         string
	}{{"admin", "user", "den"}, {"user", "admin", "boss"}} {
		_, token := env.newInvite(foxauth.NewInvite{Role: c.invited})
		who := otto().but(person{"sub": fmt.Sprint("s", i), "groups": []string{c.group}})
		env.wantRedirect(p.approve(env.beginWithInvite(token), who), "/welcome")
		u, err := env.Store.UserByIdentity(t.Context(), p.Issuer, fmt.Sprint("s", i))
		if err != nil || u.Role != c.want || seen[i] != c.want {
			t.Errorf("invited as %q: role %q, OnRegister saw %q, %v", c.invited, u.Role, seen[i], err)
		}
	}
}

func TestOIDCNameCollision(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	local := env.AddPasswordUser("otto", "")
	u := env.wantOIDC(p, otto())
	if u.ID == local || u.Username != "otto-2" {
		t.Errorf("user = %+v", u)
	}
	env.Browser().SignIn("otto") // the local account is as it was
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_identities WHERE user_id = ?`, local); n != 0 {
		t.Error("the local account got the identity")
	}
	for i := 3; i <= 20; i++ {
		env.AddUser(fmt.Sprintf("otto-%d", i), foxauth.RoleUser)
	}
	u = env.wantOIDC(p, otto().but(person{"sub": "sub-2", "email": nil}))
	if suffix, ok := strings.CutPrefix(u.Username, "otto-"); !ok || len(suffix) != 8 {
		t.Errorf("after 20 taken names: %q", u.Username)
	}
	if _, err := foxauth.NormalizeUsername(u.Username); err != nil {
		t.Errorf("%q: %v", u.Username, err)
	}
}

func TestOIDCUsernames(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	long := strings.Repeat("a", 40)
	for i, c := range []struct {
		given any
		want  string
	}{
		{"Fox.Den_1", "fox.den_1"},
		{"mail@example.com", "mail"},
		{"@handle", "handle"},
		{"Anna Maria", "anna-maria"},
		{"_.-dots", "dots"},
		{long, long[:32]},
		{long, long[:30] + "-2"},
		{"Влад", "user"},
		{"x", "user-2"},
		{"", "user-3"},
		{nil, "user-4"},
		{42, "user-5"},
		{"\u212Aelvin", "elvin"}, // the Kelvin sign is not a "k"
	} {
		u := env.wantOIDC(p, person{"sub": fmt.Sprint("s", i)}.but(person{"preferred_username": c.given}))
		if u.Username != c.want {
			t.Errorf("%v became %q, want %q", c.given, u.Username, c.want)
		}
	}
}

func TestOIDCDisplayNames(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	for i, c := range []struct {
		given any
		want  string
	}{{" Влад ", "Влад"}, {"a\nb", ""}, {strings.Repeat("a", 101), ""}, {nil, ""}, {[]string{"a"}, ""}} {
		if u := env.wantOIDC(p, person{"sub": fmt.Sprint("s", i)}.but(person{"name": c.given})); u.DisplayName != c.want {
			t.Errorf("%v became %q, want %q", c.given, u.DisplayName, c.want)
		}
	}
}

func TestOIDCEmailNeverLinks(t *testing.T) {
	t.Run("by username", func(t *testing.T) {
		env, p := newOIDCAuth(t, openOIDC)
		owner := env.addEmailUser("fox", "otto@example.com", true)
		u := env.wantOIDC(p, otto())
		if u.ID == owner || u.Username != "otto" || u.Email != "" || u.EmailConfirmed {
			t.Errorf("user = %+v", u)
		}
		env.wantEmail(owner, "otto@example.com", true)
	})
	t.Run("by username, both taken", func(t *testing.T) {
		env, p := newOIDCAuth(t, openOIDC)
		env.addEmailUser("otto", "otto@example.com", true)
		if u := env.wantOIDC(p, otto()); u.Username != "otto-2" || u.Email != "" {
			t.Errorf("user = %+v", u)
		}
	})
	t.Run("by email", func(t *testing.T) {
		env, p := newOIDCAuth(t, all(openOIDC, byEmail))
		owner := env.addEmailUser("", "otto@example.com", true)
		env.wantOIDCRefused(p, otto(), "email_taken")
		env.wantEmail(owner, "otto@example.com", true)
		u := env.wantOIDC(p, otto().but(person{"email": "other@example.com"}))
		if u.ID == owner || u.Username != "" || u.Email != "other@example.com" || !u.EmailConfirmed {
			t.Errorf("user = %+v", u)
		}
	})
}

// Whoever proves the address gets it, as with a letter.
func TestOIDCVerifiedAddressMovesFromWhoNeverConfirmedIt(t *testing.T) {
	for _, identifier := range []foxauth.Identifier{foxauth.ByUsername, foxauth.ByEmail} {
		env, p := newOIDCAuth(t, all(openOIDC, func(c *foxauth.Config) { c.Identifier = identifier }))
		squatter := env.addEmailUser("fox", "otto@example.com", false)
		if u := env.wantOIDC(p, otto()); u.Email != "otto@example.com" || !u.EmailConfirmed {
			t.Errorf("%s: user = %+v", identifier, u)
		}
		env.wantEmail(squatter, "", false)
	}
}

func TestOIDCEmailVerifiedClaim(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC) // with a mailer an unproven address is not stored at all
	for i, c := range []struct {
		claim    any
		verified bool
	}{{true, true}, {"true", true}, {false, false}, {"false", false}, {"yes", false}, {1, false}, {nil, false}} {
		email := fmt.Sprintf("a%d@example.com", i)
		u := env.wantOIDC(p, otto().but(person{"sub": fmt.Sprint("s", i), "email": email, "email_verified": c.claim}))
		if u.EmailConfirmed != c.verified || (u.Email == email) != c.verified {
			t.Errorf("claim %v: %q, %v", c.claim, u.Email, u.EmailConfirmed)
		}
	}
	// An address our own rules refuse is no address.
	if u := env.wantOIDC(p, otto().but(person{"sub": "bad", "email": "not an address"})); u.Email != "" || u.EmailConfirmed {
		t.Errorf("user = %+v", u)
	}
}

func TestOIDCUnverifiedAddress(t *testing.T) {
	unproven := func(sub, email string) person {
		return otto().but(person{"sub": sub, "email": email, "email_verified": false})
	}
	for _, identifier := range []foxauth.Identifier{foxauth.ByUsername, foxauth.ByEmail} {
		t.Run(string(identifier), func(t *testing.T) {
			// ByEmail cannot be open without a mailer, so the group lets people in.
			env, p := newOIDCAuth(t, all(withoutMailer, withGroups("den", ""), func(c *foxauth.Config) { c.Identifier = identifier }))
			confirmed := env.addEmailUser("a", "a@example.com", true)
			claimed := env.addEmailUser("b", "b@example.com", false)
			for sub, c := range map[string]struct{ email, want string }{
				"s1": {"free@example.com", "free@example.com"},
				"s2": {"a@example.com", ""},
				"s3": {"b@example.com", ""},
			} {
				u := env.wantOIDC(p, unproven(sub, c.email).but(person{"groups": "den"}))
				if u.Email != c.want || u.EmailConfirmed {
					t.Errorf("%s: %q, %v", c.email, u.Email, u.EmailConfirmed)
				}
			}
			env.wantEmail(confirmed, "a@example.com", true)
			env.wantEmail(claimed, "b@example.com", false)
		})
	}
}

// Two tabs, or an impatient second click: one account, and both are signed in.
func TestOIDCSimultaneousFirstSignIns(t *testing.T) {
	for name, tweak := range map[string]func(*foxauth.Config){
		"open":     openOIDC,
		"invite":   withMode(foxauth.InviteOnly),
		"by email": all(openOIDC, byEmail),
	} {
		t.Run(name, func(t *testing.T) {
			env, p := newOIDCAuth(t, tweak)
			_, token := env.newInvite(foxauth.NewInvite{})
			other := env.Browser()
			mine, theirs := p.approve(env.beginWithInvite(token), otto()), p.approve(other.beginWithInvite(token), otto())
			// The other tab finishes after this one has found no account and before it makes one.
			var begun atomic.Bool // not sync.Once: the other tab comes through here as well
			env.Store.beforeRegister = func() {
				if begun.CompareAndSwap(false, true) {
					if _, location := other.visit(theirs); location != "/welcome" {
						t.Errorf("the other tab led to %q", location)
					}
				}
			}
			env.wantRedirect(mine, "/welcome")
			env.wantMe(http.StatusOK)
			other.wantMe(http.StatusOK)
			users, sessions := env.QueryInt(`SELECT COUNT(*) FROM auth_users`), env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`)
			if users != 1 || sessions != 2 {
				t.Errorf("%d users, %d sessions", users, sessions)
			}
		})
	}
}

func TestOIDCSimultaneousSignInsInParallel(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	const tabs = 8
	var wg sync.WaitGroup
	for range tabs {
		browser := env.Browser()
		callback := p.approve(browser.beginOIDC(""), otto())
		wg.Go(func() {
			if _, location := browser.visit(callback); location != "/" {
				t.Errorf("led to %q", location)
			}
		})
	}
	wg.Wait()
	users, sessions := env.QueryInt(`SELECT COUNT(*) FROM auth_users`), env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`)
	if users != 1 || sessions != tabs {
		t.Errorf("%d users, %d sessions", users, sessions)
	}
}

// The account goes after the sign-in was checked and before the session exists.
func TestOIDCAccountDeletedDuringSignIn(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	u := env.wantOIDC(p, otto())
	env.Store.beforeIdentitySession = func() {
		if err := env.Store.DeleteUser(t.Context(), u.ID); err != nil {
			t.Error(err)
		}
	}
	env.wantOIDCRefused(p, otto(), "no_access")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

func TestOIDCEndsTheOldSession(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	old := env.AddPasswordUser("cat", "")
	env.SignIn("cat")
	callback := p.approve(env.beginOIDC(""), otto())
	env.wantMe(http.StatusOK)
	env.wantRedirect(callback, "/")
	if _, body := env.Get("/whoami"); body != "otto" {
		t.Errorf("signed in as %q", body)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?`, old); n != 0 {
		t.Error("the old session is still there")
	}
	// A failed sign-in leaves the person signed in as before.
	env.beginOIDC("")
	env.wantRedirect(oidcCallback, "/login?error=ceremony_expired")
	env.wantMe(http.StatusOK)
}

func TestOIDCAccountHasNoPassword(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.oidcLogin(p, otto())
	status, body, _ := env.changePassword("", newPassword)
	wantError(t, status, body, http.StatusConflict, "no_password")
	status, body, _ = env.postJSON(registerBegin, map[string]string{"password": ""})
	wantError(t, status, body, http.StatusConflict, "no_password")
	status, body, _ = env.Browser().PostLogin("otto", "")
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
}

func TestOIDCStartLimitPerAddress(t *testing.T) {
	env, _ := newOIDCAuth(t, openOIDC)
	for i := range 60 {
		if i%2 == 0 {
			env.beginOIDC("")
		} else {
			env.beginWithInvite("")
		}
	}
	stored := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`)
	env.wantRedirect(oidcStart, "/login?error=too_many_attempts")
	status, body, hdr := env.postJSON(oidcStart, map[string]string{})
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != stored {
		t.Errorf("%d ceremonies, want %d", n, stored)
	}
	env.beginPasskeyLogin() // its allowance is its own
	env.Clock.Advance(15 * time.Minute)
	env.beginOIDC("")
}

// Any page can make a visitor's browser open the callback, for example with image tags. That must not use
// up the allowance with which the visitor signs in.
func TestOIDCCallbackCountsAgainstNobody(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.AddPasswordUser("fox", "")
	callback := p.approve(env.beginOIDC(""), otto())
	visitor := env.Browser()
	for range 35 {
		visitor.wantRedirect(oidcCallback, "/login?error=ceremony_expired")
	}
	env.wantRedirect(callback, "/")
	visitor.SignIn("fox")
	status, body, _ := visitor.Post(loginFinish, "{}")
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired") // and not 429
}

func TestOIDCFaultsCountAgainstNobody(t *testing.T) {
	env, p := newOIDCAuth(t, openOIDC)
	env.Exec(`CREATE TRIGGER no_more BEFORE INSERT ON auth_sessions BEGIN SELECT RAISE(ABORT, 'full'); END`)
	for range 32 {
		env.wantOIDCRefused(p, otto(), "internal")
	}
}

// Only a person who follows a link begins a sign-in: an image or a prefetch is refused and leaves nothing behind.
func TestOIDCStartIsForNavigation(t *testing.T) {
	env, _ := newOIDCAuth(t, openOIDC)
	start := func(mode string) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, env.Server.URL+oidcStart, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Sec-Fetch-Mode", mode)
		resp, err := http.DefaultTransport.RoundTrip(req) // follows no redirect
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header
	}
	for i := range 65 { // more than the limit of sign-ins begun
		status, body, hdr := start([]string{"no-cors", "cors", "same-origin"}[i%3])
		wantError(t, status, body, http.StatusBadRequest, "bad_request")
		if len(hdr.Values("Set-Cookie")) != 0 {
			t.Fatal("a cookie was set")
		}
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 0 {
		t.Errorf("%d ceremonies stored", n)
	}
	if status, _, hdr := start("navigate"); status != http.StatusFound || !strings.Contains(hdr.Get("Location"), "/authorize?") {
		t.Errorf("a link answered %d to %q", status, hdr.Get("Location"))
	}
}

func TestOIDCOnRegisterErrorIsInternal(t *testing.T) {
	for _, cause := range []error{foxauth.ErrUsernameTaken, foxauth.ErrEmailTaken, foxauth.ErrUsed, foxauth.ErrIdentityTaken} {
		t.Run(cause.Error(), func(t *testing.T) {
			calls := 0
			opts := sqlite.Options{OnRegister: func(context.Context, *sql.Tx, foxauth.User, json.RawMessage) error {
				calls++
				return cause
			}}
			p := newFakeProvider(t)
			env := newTestAuthWith(t, func(c *foxauth.Config) { p.configure(c); openOIDC(c) }, opts, "&_txlock=immediate")
			p.clock = env.Clock
			env.wantOIDCRefused(p, otto(), "internal")
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 || calls != 1 {
				t.Errorf("%d users after %d calls", n, calls)
			}
		})
	}
}

// Anybody can begin a sign-in, and each leaves a row behind. They go even where nobody signs in.
func TestAbandonedOIDCSignInsAreRemoved(t *testing.T) {
	env, _ := newOIDCAuth(t, openOIDC)
	for range 5 {
		env.beginOIDC("")
	}
	env.Clock.Advance(time.Hour)
	env.beginOIDC("")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 1 {
		t.Errorf("%d ceremonies stored, want only the last", n)
	}
}

func TestOIDCFailuresAreLoggedWithoutSecrets(t *testing.T) {
	for name, c := range map[string]struct {
		before func(p *fakeProvider)
		query  string // added to the callback
		groups string
		level  string
		want   string
	}{
		"client secret": {before: func(p *fakeProvider) {
			p.answer = func(w http.ResponseWriter, r *http.Request) {
				answerJSON(w, 401, map[string]string{"error": "invalid_client", "error_description": r.FormValue("code")})
			}
		}, level: "WARN", want: "invalid_client"},
		"not JSON": {before: func(p *fakeProvider) {
			p.answer = func(w http.ResponseWriter, r *http.Request) { http.Error(w, "sent "+r.FormValue("code"), 502) }
		}, level: "WARN", want: "502"},
		"unreachable token endpoint": {before: func(p *fakeProvider) {
			p.answer = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
		}, level: "WARN", want: "EOF"},
		"audience": {before: func(p *fakeProvider) {
			p.tamper = func(c map[string]any) { c["aud"] = "private-audience" }
		}, level: "WARN", want: "expected audience"},
		"issuer": {before: func(p *fakeProvider) {
			p.tamper = func(c map[string]any) { c["iss"] = "https://private-issuer" }
		}, level: "WARN", want: "issued by a different provider"},
		"expired": {before: func(p *fakeProvider) {
			p.tamper = func(c map[string]any) { c["exp"] = 12345 }
		}, level: "WARN", want: "token is expired"},
		"nonce": {before: func(p *fakeProvider) {
			p.tamper = func(c map[string]any) { c["nonce"] = "private-nonce" }
		}, level: "WARN", want: "nonce"},
		"userinfo": {groups: "den", before: func(p *fakeProvider) {
			p.userinfo = map[string]any{"sub": "private-subject"}
		}, level: "WARN", want: "userinfo"},
		"userinfo fails": {groups: "den", before: func(p *fakeProvider) {}, level: "WARN", want: "ask userinfo: answered 500"},
		"foreign key":    {before: func(p *fakeProvider) { p.signWith = p.foreignKey() }, level: "WARN", want: "failed to verify signature"},
		"shared key":     {before: func(p *fakeProvider) { p.signWith = sharedKey() }, level: "WARN", want: "unexpected signature algorithm"},
		"no groups claim": {groups: "den", before: func(p *fakeProvider) {
			p.userinfo = map[string]any{"sub": "sub-1"}
		}, level: "WARN", want: "claim=groups"},
		"denied":    {query: "&error=access_denied", level: "DEBUG", want: "access_denied"},
		"no access": {groups: "den", before: func(p *fakeProvider) { p.userinfo = map[string]any{"sub": "sub-1"} }, level: "DEBUG", want: "no_access"},
	} {
		t.Run(name, func(t *testing.T) {
			var logs syncBuilder
			env, p := newOIDCAuth(t, all(openOIDC, withGroups(c.groups, ""), func(cfg *foxauth.Config) {
				cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			}))
			if c.before != nil {
				c.before(p)
			}
			callback := p.approve(env.beginOIDC(""), otto())
			secrets := []string{env.oidcSecret(), clientSecret, "access-token", "eyJ", "no userinfo", "private", "12345", "sub-1", "otto", "Otto"}
			for _, values := range mustURL(t, callback).Query() {
				secrets = append(secrets, values...)
			}
			if _, location := env.visit(callback + c.query); location == "/" {
				t.Fatal("signed in")
			}
			if !strings.Contains(logs.String(), "level="+c.level) || !strings.Contains(logs.String(), c.want) {
				t.Errorf("logged %q, want %s and %q", logs.String(), c.level, c.want)
			}
			for _, secret := range secrets {
				if strings.Contains(logs.String(), secret) {
					t.Errorf("the log holds %q: %s", secret, logs.String())
				}
			}
		})
	}
}

func TestOIDCDiscoveryFailureIsLogged(t *testing.T) {
	var logs syncBuilder
	env, p := newOIDCAuth(t, func(c *foxauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	p.down = true
	env.wantRedirect(oidcStart, "/login?error=provider_unavailable")
	if !strings.Contains(logs.String(), "503") {
		t.Errorf("logged %q", logs.String())
	}
}
