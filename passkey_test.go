package foxauth_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// device is a phone or a security key with one passkey on it.
type device struct {
	rp   virtualwebauthn.RelyingParty
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

func newDevice() *device {
	return &device{
		rp:   virtualwebauthn.RelyingParty{ID: "localhost", Name: "localhost", Origin: "http://localhost"},
		auth: virtualwebauthn.NewAuthenticator(),
		cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

// create answers the options of a registration, as navigator.credentials.create does.
func (d *device) create(t *testing.T, options string) string {
	t.Helper()
	o, err := virtualwebauthn.ParseAttestationOptions(options)
	if err != nil {
		t.Fatalf("options %s: %v", options, err)
	}
	d.auth.Options.UserHandle = []byte(o.UserID)
	return virtualwebauthn.CreateAttestationResponse(d.rp, d.auth, d.cred, *o)
}

// get answers the options of a sign-in, as navigator.credentials.get does.
func (d *device) get(t *testing.T, options string) string {
	t.Helper()
	o, err := virtualwebauthn.ParseAssertionOptions(options)
	if err != nil {
		t.Fatalf("options %s: %v", options, err)
	}
	return virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *o)
}

type apiPasskey struct {
	ID, Name  string
	CreatedAt string  `json:"created_at"`
	LastUsed  *string `json:"last_used"`
}

const (
	registerBegin  = "/api/auth/passkeys/register/begin"
	registerFinish = "/api/auth/passkeys/register/finish"
	loginBegin     = "/api/auth/passkeys/login/begin"
	loginFinish    = "/api/auth/passkeys/login/finish"
)

// beginPasskey starts a registration with the right password and returns the options.
func (e *testEnv) beginPasskey() string {
	e.t.Helper()
	status, body, _ := e.postJSON(registerBegin, map[string]string{"password": goodPassword})
	if status != http.StatusOK {
		e.t.Fatalf("begin registration: %d %s", status, body)
	}
	return body
}

// addPasskey registers the passkey of d for the account this browser is signed in to.
func (e *testEnv) addPasskey(d *device, name string) apiPasskey {
	e.t.Helper()
	status, body, _ := e.Post(registerFinish+"?name="+url.QueryEscape(name), d.create(e.t, e.beginPasskey()))
	if status != http.StatusCreated {
		e.t.Fatalf("finish registration: %d %s", status, body)
	}
	var p apiPasskey
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *testEnv) beginPasskeyLogin() string {
	e.t.Helper()
	status, body, _ := e.Post(loginBegin, "")
	if status != http.StatusOK {
		e.t.Fatalf("begin sign-in: %d %s", status, body)
	}
	return body
}

func (e *testEnv) passkeyLogin(d *device) (int, string, http.Header) {
	e.t.Helper()
	return e.Post(loginFinish, d.get(e.t, e.beginPasskeyLogin()))
}

func (e *testEnv) passkeys() []apiPasskey {
	e.t.Helper()
	status, body := e.Get("/api/auth/passkeys")
	var list []apiPasskey
	if err := json.Unmarshal([]byte(body), &list); status != http.StatusOK || err != nil {
		e.t.Fatalf("passkeys: %d %s", status, body)
	}
	return list
}

// foxWithPasskey is an account with a password and the returned passkey, signed in.
func foxWithPasskey(t *testing.T, tweak func(*foxauth.Config)) (env *testEnv, userID string, d *device, p apiPasskey) {
	t.Helper()
	env = newTestAuth(t, tweak)
	userID = env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	d = newDevice()
	return env, userID, d, env.addPasskey(d, "Phone")
}

func TestPasskeyRoundTrip(t *testing.T) {
	env, userID, d, p := foxWithPasskey(t, nil)
	if p.ID == "" || p.Name != "Phone" || p.CreatedAt != "2027-01-01T12:00:00Z" || p.LastUsed != nil {
		t.Errorf("new passkey = %+v", p)
	}
	if status, body, _ := env.Post("/api/auth/logout", ""); status != http.StatusNoContent {
		t.Fatalf("logout: %d %s", status, body)
	}
	env.wantMe(http.StatusUnauthorized)

	for range 2 { // what the first sign-in stores must be good for the next
		env.Clock.Advance(time.Hour)
		status, body, _ := env.passkeyLogin(d)
		if status != http.StatusOK || !strings.Contains(body, `"id":"`+userID+`"`) || !strings.Contains(body, `"username":"fox"`) {
			t.Fatalf("sign-in: %d %s", status, body)
		}
		env.wantMe(http.StatusOK)
	}
	list := env.passkeys()
	if len(list) != 1 || list[0].ID != p.ID || list[0].LastUsed == nil || *list[0].LastUsed != "2027-01-01T14:00:00Z" {
		t.Errorf("passkeys = %+v", list)
	}
}

func TestPasskeyOptions(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) {
		c.PublicURL, c.SiteName = "http://localhost:8443", "Fox Den"
	})
	userID := env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	var created struct {
		PublicKey struct {
			RP                     struct{ ID, Name string }
			User                   struct{ ID, Name, DisplayName string }
			Attestation            string
			Timeout                int
			AuthenticatorSelection struct {
				ResidentKey, UserVerification string
				RequireResidentKey            bool
			}
			ExcludeCredentials []struct{ ID string }
		}
	}
	if err := json.Unmarshal([]byte(env.beginPasskey()), &created); err != nil {
		t.Fatal(err)
	}
	o := created.PublicKey
	if o.RP.ID != "localhost" || o.RP.Name != "Fox Den" {
		t.Errorf("rp = %+v", o.RP)
	}
	if s := o.AuthenticatorSelection; s.ResidentKey != "required" || s.UserVerification != "required" || !s.RequireResidentKey {
		t.Errorf("authenticatorSelection = %+v", s)
	}
	if o.Attestation != "none" || o.Timeout != 600_000 || len(o.ExcludeCredentials) != 0 {
		t.Errorf("options = %+v", o)
	}
	handle, err := virtualwebauthn.ParseAttestationOptions(env.beginPasskey())
	if err != nil || handle.UserID != userID || o.User.Name != "fox" || o.User.DisplayName != "fox" {
		t.Errorf("user = %+v, handle %q, %v", o.User, handle.UserID, err)
	}

	// The origin has the port, the relying party id has not.
	d := newDevice()
	d.rp.Origin = "http://localhost:8443"
	env.addPasskey(d, "")
	handle, err = virtualwebauthn.ParseAttestationOptions(env.beginPasskey())
	if err != nil || !d.cred.IsExcludedForAttestation(*handle) {
		t.Errorf("the account's passkey is not excluded: %+v, %v", handle, err)
	}

	var request struct{ PublicKey map[string]any }
	if err := json.Unmarshal([]byte(env.beginPasskeyLogin()), &request); err != nil {
		t.Fatal(err)
	}
	if o := request.PublicKey; o["rpId"] != "localhost" || o["userVerification"] != "required" || o["allowCredentials"] != nil {
		t.Errorf("sign-in options = %v", o)
	}
}

func TestPasskeyRelyingPartyNameDefaultsToTheHost(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	if o, err := virtualwebauthn.ParseAttestationOptions(env.beginPasskey()); err != nil || o.RelyingPartyName != "localhost" {
		t.Errorf("options = %+v, %v", o, err)
	}
}

func TestPasskeyCookie(t *testing.T) {
	for _, tc := range []struct {
		publicURL, name string
		secure          bool
	}{
		{"https://example.com", "__Host-foxauth-passkey-login", true},
		{"http://localhost", loginCookie, false},
	} {
		t.Run(tc.publicURL, func(t *testing.T) {
			env := newTestAuth(t, func(c *foxauth.Config) { c.PublicURL = tc.publicURL })
			post := func(path string, cookies ...*http.Cookie) *http.Cookie {
				t.Helper()
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				env.Auth.Handler().ServeHTTP(rec, req)
				set := rec.Result().Cookies()
				if len(set) != 1 {
					t.Fatalf("%s set %d cookies", path, len(set))
				}
				c := set[0]
				if c.Name != tc.name || !c.HttpOnly || c.Secure != tc.secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
					t.Errorf("%s set %+v", path, c)
				}
				return c
			}
			begun := post(loginBegin)
			if begun.Value == "" || begun.MaxAge != 600 {
				t.Errorf("begin set %+v", begun)
			}
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens WHERE kind = 'passkey_login' AND token_hash = ?`, foxauth.HashSecret(begun.Value)); n != 1 {
				t.Error("the state is not stored under the hash of the cookie's secret")
			}
			if c := post(loginFinish, begun); c.Value != "" || c.MaxAge != -1 {
				t.Errorf("finish did not clear the cookie: %+v", c)
			}
		})
	}
}

const loginCookie, registerCookie, oidcCookie = "foxauth-passkey-login", "foxauth-passkey-register", "foxauth-oidc"

// setCookie puts a cookie into the browser, for example one that a finish has cleared.
func (e *testEnv) setCookie(name, value string) {
	e.Client.Jar.SetCookies(mustURL(e.t, e.Server.URL), []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

func (e *testEnv) cookie(name string) string {
	e.t.Helper()
	for _, c := range e.Client.Jar.Cookies(mustURL(e.t, e.Server.URL)) {
		if c.Name == name {
			return c.Value
		}
	}
	e.t.Fatalf("no cookie %s", name)
	return ""
}

func TestPasskeyChallengeIsSingleUse(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	other := newDevice()
	registration, secret := other.create(t, env.beginPasskey()), env.cookie(registerCookie)
	// A failure uses the state up as well as a success does.
	status, body, _ := env.Post(registerFinish, "{}")
	wantError(t, status, body, http.StatusBadRequest, "invalid_passkey")
	env.setCookie(registerCookie, secret)
	status, body, _ = env.Post(registerFinish, registration)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")

	signIn, secret := d.get(t, env.beginPasskeyLogin()), env.cookie(loginCookie)
	if status, body, _ := env.Post(loginFinish, signIn); status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", status, body)
	}
	env.setCookie(loginCookie, secret)
	status, body, _ = env.Post(loginFinish, signIn)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")

	signIn, secret = d.get(t, env.beginPasskeyLogin()), env.cookie(loginCookie)
	status, body, _ = env.Post(loginFinish, "{}")
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	env.setCookie(loginCookie, secret)
	status, body, _ = env.Post(loginFinish, signIn)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")
}

func TestPasskeyChallengeExpires(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	registration := newDevice().create(t, env.beginPasskey())
	env.Clock.Advance(11 * time.Minute)
	status, body, _ := env.Post(registerFinish, registration)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")

	signIn := d.get(t, env.beginPasskeyLogin())
	env.Clock.Advance(11 * time.Minute)
	status, body, _ = env.Post(loginFinish, signIn)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")

	signIn = d.get(t, env.beginPasskeyLogin())
	env.Clock.Advance(9 * time.Minute)
	if status, body, _ := env.Post(loginFinish, signIn); status != http.StatusOK {
		t.Errorf("after 9 minutes: %d %s", status, body)
	}
}

// The webauthn library can set an expiry too, but by the real clock. Only the token's, which
// follows Config.Now, may count.
func TestPasskeyCeremonyHasNoExpiryFromTheLibrary(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	env.beginPasskey()
	env.beginPasskeyLogin()
	for _, kind := range []string{"passkey_register", "passkey_login"} {
		var expires time.Time
		var raw string
		err := env.DB.QueryRow(`SELECT data ->> '$.session.expires' FROM auth_tokens WHERE kind = ?`, kind).Scan(&raw)
		if err == nil {
			expires, err = time.Parse(time.RFC3339, raw)
		}
		if err != nil || !expires.IsZero() {
			t.Errorf("%s: the library's expiry is %q, %v, want the zero time", kind, raw, err)
		}
	}
}

// Some browsers and password managers report extensions nobody asked for.
func TestPasskeyWithUnrequestedExtensions(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	d := newDevice()
	d.auth.Options.ClientExtensionResults = map[string]any{"credProps": map[string]any{"rk": true}}
	env.addPasskey(d, "Key")
	if status, body, _ := env.Browser().passkeyLogin(d); status != http.StatusOK {
		t.Errorf("sign-in: %d %s", status, body)
	}
}

func TestPasskeyCeremoniesAreNotInterchangeable(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	// The cookies differ, so the secret is put where the other ceremony looks for its own.
	registration := newDevice().create(t, env.beginPasskey())
	env.setCookie(loginCookie, env.cookie(registerCookie))
	status, body, _ := env.Post(loginFinish, registration)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")
	signIn := d.get(t, env.beginPasskeyLogin())
	env.setCookie(registerCookie, env.cookie(loginCookie))
	status, body, _ = env.Post(registerFinish, signIn)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")

	// The answer to another challenge than the one this browser was given.
	old := d.get(t, env.beginPasskeyLogin())
	env.beginPasskeyLogin()
	status, body, _ = env.Post(loginFinish, old)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
}

// A sign-in page begins a ceremony when it is opened. In another tab it must not end a registration.
func TestPasskeySignInInAnotherTab(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	registration := newDevice().create(t, env.beginPasskey())
	signIn := d.get(t, env.beginPasskeyLogin())
	if status, body, _ := env.Post(registerFinish, registration); status != http.StatusCreated {
		t.Errorf("registration: %d %s", status, body)
	}
	if status, body, _ := env.Post(loginFinish, signIn); status != http.StatusOK {
		t.Errorf("sign-in: %d %s", status, body)
	}
}

func TestPasskeyWrongOrigin(t *testing.T) {
	var logs syncBuilder
	env, _, d, _ := foxWithPasskey(t, func(c *foxauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	for name, change := range map[string]func(*device){
		"origin":           func(d *device) { d.rp.Origin = "https://evil.example.com" },
		"port":             func(d *device) { d.rp.Origin = "http://localhost:81" },
		"relying party":    func(d *device) { d.rp.ID = "evil.example.com" },
		"user not checked": func(d *device) { d.auth.Options.UserNotVerified = true },
	} {
		t.Run(name, func(t *testing.T) {
			bad := newDevice()
			change(bad)
			status, body, _ := env.Post(registerFinish, bad.create(t, env.beginPasskey()))
			wantError(t, status, body, http.StatusBadRequest, "invalid_passkey")

			bad = &device{d.rp, d.auth, d.cred}
			change(bad)
			status, body, _ = env.Browser().passkeyLogin(bad)
			wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
		})
	}
	if n := len(env.passkeys()); n != 1 {
		t.Errorf("%d passkeys, want 1", n)
	}
	// The library's reason is for the operator: in the log, at debug level only.
	for line := range strings.Lines(logs.String()) {
		if !strings.Contains(line, "level=DEBUG") {
			t.Errorf("logged: %s", line)
		}
	}
	if !strings.Contains(logs.String(), "origin") {
		t.Errorf("the reason is not logged: %q", logs.String())
	}
	if id := base64.RawURLEncoding.EncodeToString(d.cred.ID); strings.Contains(logs.String(), id) {
		t.Error("the log holds the credential id")
	}
}

func TestPasskeyOfOtherUser(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.AddPasswordUser("cat", "")
	env.SignIn("fox")
	registration := newDevice().create(t, env.beginPasskey())
	env.SignIn("cat") // the same browser, so the ceremony's cookie stays
	status, body, _ := env.Post(registerFinish, registration)
	wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_passkeys`); n != 0 {
		t.Errorf("%d passkeys", n)
	}
}

// The user handle and the credential must belong together, or one could sign in as anybody.
func TestPasskeyWithAnotherUsersHandle(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	victim := env.AddPasswordUser("cat", "")
	for _, handle := range []string{victim, "nobody", ""} {
		forged := &device{d.rp, d.auth, d.cred}
		forged.auth.Options.UserHandle = []byte(handle)
		status, body, _ := env.Browser().passkeyLogin(forged)
		wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	}
}

func TestDeletedPasskeyStopsWorking(t *testing.T) {
	env, _, d, p := foxWithPasskey(t, nil)
	kept := newDevice()
	env.addPasskey(kept, "Key")
	if status, body, _ := env.Send(http.MethodDelete, "/api/auth/passkeys/"+p.ID, ""); status != http.StatusNoContent {
		t.Fatalf("delete: %d %s", status, body)
	}
	status, body, _ := env.Browser().passkeyLogin(d)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	if status, body, _ := env.Browser().passkeyLogin(kept); status != http.StatusOK {
		t.Errorf("the other passkey: %d %s", status, body)
	}
	status, body, _ = env.Send(http.MethodDelete, "/api/auth/passkeys/"+p.ID, "")
	wantError(t, status, body, http.StatusNotFound, "not_found")
}

func TestPasswordStaysAfterLastPasskeyDeleted(t *testing.T) {
	env, _, _, p := foxWithPasskey(t, nil)
	if status, body, _ := env.Send(http.MethodDelete, "/api/auth/passkeys/"+p.ID, ""); status != http.StatusNoContent {
		t.Fatalf("delete: %d %s", status, body)
	}
	if _, body := env.Get("/api/auth/passkeys"); body != "[]\n" {
		t.Errorf("passkeys = %s", body)
	}
	env.wantMe(http.StatusOK)
	env.Browser().SignIn("fox")
}

func TestPasskeysAreOwnOnly(t *testing.T) {
	env, _, _, p := foxWithPasskey(t, nil)
	env.AddPasswordUser("cat", "")
	cat := env.Browser()
	cat.SignIn("cat")
	if n := len(cat.passkeys()); n != 0 {
		t.Errorf("another person sees %d passkeys", n)
	}
	status, body, _ := cat.Send(http.MethodDelete, "/api/auth/passkeys/"+p.ID, "")
	wantError(t, status, body, http.StatusNotFound, "not_found")
	if n := len(env.passkeys()); n != 1 {
		t.Errorf("%d passkeys left", n)
	}
}

func TestPasskeyRoutesNeedSignIn(t *testing.T) {
	env := newTestAuth(t, nil)
	for _, r := range [][2]string{
		{http.MethodGet, "/api/auth/passkeys"},
		{http.MethodDelete, "/api/auth/passkeys/x"},
		{http.MethodPost, registerBegin},
		{http.MethodPost, registerFinish},
	} {
		status, body, _ := env.Send(r[0], r[1], "{}")
		wantError(t, status, body, http.StatusUnauthorized, "unauthorized")
	}
}

// A stolen session alone must not be enough to add a passkey, nor help to guess the password.
func TestAddingAPasskeyNeedsThePassword(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	for range 10 {
		status, body, hdr := env.postJSON(registerBegin, map[string]string{"password": "wrong password"})
		wantError(t, status, body, http.StatusForbidden, "wrong_password")
		if len(hdr.Values("Set-Cookie")) != 0 {
			t.Fatal("a refused ceremony set a cookie")
		}
	}
	status, body, _ := env.postJSON(registerBegin, map[string]string{"password": goodPassword})
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	status, body, _ = env.Browser().PostLogin("fox", goodPassword) // one count for both
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")

	external := env.Browser()
	external.Login(env.AddUser("external", foxauth.RoleUser))
	status, body, _ = external.postJSON(registerBegin, map[string]string{"password": ""})
	wantError(t, status, body, http.StatusConflict, "no_password")
}

func TestPasswordChangedDuringPasskeyRegistration(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	registration := newDevice().create(t, env.beginPasskey())
	if status, body, _ := env.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("change: %d %s", status, body)
	}
	status, body, _ := env.Post(registerFinish, registration)
	wantError(t, status, body, http.StatusForbidden, "wrong_password")
	if n := len(env.passkeys()); n != 0 {
		t.Errorf("%d passkeys", n)
	}
}

func TestAccountDeletedDuringPasskeyRegistration(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	registration := newDevice().create(t, env.beginPasskey())
	env.Store.beforeAddPasskey = func() {
		if err := env.Store.DeleteUser(t.Context(), id); err != nil {
			t.Error(err)
		}
	}
	status, body, _ := env.Post(registerFinish, registration)
	wantError(t, status, body, http.StatusUnauthorized, "unauthorized")
}

func TestPasskeyNames(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	for given, want := range map[string]string{
		"":                       "Passkey",
		"   ":                    "Passkey",
		" Лисий ключ ":           "Лисий ключ",
		strings.Repeat("й", 100): strings.Repeat("й", 100),
	} {
		if p := env.addPasskey(newDevice(), given); p.Name != want {
			t.Errorf("name %q became %q", given, p.Name)
		}
	}
	for _, bad := range []string{strings.Repeat("a", 101), "a\nb", "\xff"} {
		status, body, _ := env.Post(registerFinish+"?name="+url.QueryEscape(bad), newDevice().create(t, env.beginPasskey()))
		wantError(t, status, body, http.StatusBadRequest, "invalid_name")
	}
}

func TestPasskeyExists(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	env.AddPasswordUser("cat", "")
	cat := env.Browser()
	cat.SignIn("cat")
	for _, browser := range []*testEnv{env, cat} {
		status, body, _ := browser.Post(registerFinish, d.create(t, browser.beginPasskey()))
		wantError(t, status, body, http.StatusConflict, "passkey_exists")
	}
}

func TestTooManyPasskeys(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	for i := range foxauth.MaxPasskeys - 1 {
		env.addPasskey(newDevice(), fmt.Sprintf("Key %d", i))
	}
	registration := newDevice().create(t, env.beginPasskey())
	// The last place goes to another browser while this one is busy.
	err := env.Store.AddPasskey(t.Context(), id, goodHash(), foxauth.StoredPasskey{
		Passkey: foxauth.Passkey{ID: "last", Name: "Last", CreatedAt: env.Clock.Now()}, CredentialID: []byte("last"), Credential: []byte("{}"),
	})
	if err != nil {
		t.Fatal(err)
	}
	status, body, _ := env.Post(registerFinish, registration)
	wantError(t, status, body, http.StatusConflict, "too_many_passkeys")
	status, body, _ = env.postJSON(registerBegin, map[string]string{"password": goodPassword})
	wantError(t, status, body, http.StatusConflict, "too_many_passkeys")
}

func TestPasskeyLoginLimitPerAddress(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	visitor := env.Browser()
	for i := range 35 { // a right passkey is no guess
		if status, body, _ := visitor.passkeyLogin(d); status != http.StatusOK {
			t.Fatalf("sign-in %d: %d %s", i, status, body)
		}
	}
	for range 15 {
		status, body, _ := visitor.passkeyLogin(newDevice())
		wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
		status, body, _ = visitor.Post(loginFinish, "{}") // no ceremony under way
		wantError(t, status, body, http.StatusBadRequest, "ceremony_expired")
	}
	status, body, hdr := visitor.passkeyLogin(d)
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	status, body, _ = visitor.PostLogin("fox", goodPassword) // one allowance for both
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
}

// Beginning a sign-in is open to everybody and stores something, so it has a limit. It is apart
// from the one for guesses: a sign-in page may begin a ceremony each time it is opened.
func TestBeginPasskeyLoginLimitPerAddress(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	visitor := env.Browser()
	for i := range 60 {
		if i%10 == 0 { // a sign-in that succeeds does not give it back
			if status, body, _ := visitor.passkeyLogin(d); status != http.StatusOK {
				t.Fatalf("sign-in: %d %s", status, body)
			}
			continue
		}
		visitor.beginPasskeyLogin()
	}
	stored := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`)
	status, body, hdr := visitor.Post(loginBegin, "")
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" || len(hdr.Values("Set-Cookie")) != 0 {
		t.Errorf("headers: %v", hdr)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != stored {
		t.Errorf("a refused request changed the stored ceremonies from %d to %d", stored, n)
	}
	visitor.SignIn("fox") // the password still works
	env.Clock.Advance(15 * time.Minute)
	visitor.beginPasskeyLogin()
}

func TestPasskeyLoginFaultGivesTheAttemptBack(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	visitor := env.Browser()
	env.Exec(`CREATE TRIGGER no_more BEFORE INSERT ON auth_sessions BEGIN SELECT RAISE(ABORT, 'full'); END`)
	for range 32 {
		status, body, _ := visitor.passkeyLogin(d)
		wantError(t, status, body, http.StatusInternalServerError, "internal")
	}
	env.Exec(`DROP TRIGGER no_more`)
	env.Clock.Advance(15 * time.Minute)                  // beginning has a limit of its own
	env.Exec(`ALTER TABLE auth_passkeys RENAME TO gone`) // the passkeys cannot be read
	for range 32 {
		status, body, _ := visitor.passkeyLogin(d)
		wantError(t, status, body, http.StatusInternalServerError, "internal")
	}
}

func TestPasskeyLoginEndsTheOldSession(t *testing.T) {
	env, _, d, _ := foxWithPasskey(t, nil)
	old := env.AddPasswordUser("cat", "")
	browser := env.Browser()
	browser.SignIn("cat")
	if status, body, _ := browser.passkeyLogin(d); status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", status, body)
	}
	if _, body := browser.Get("/whoami"); body != "fox" {
		t.Errorf("signed in as %q", body)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?`, old); n != 0 {
		t.Error("the old session is still there")
	}
}

// The passkey goes after its signature was checked and before the session exists.
func TestPasskeyGoneDuringSignIn(t *testing.T) {
	for name, remove := range map[string]func(env *testEnv, userID, passkeyID string) error{
		"passkey deleted": func(env *testEnv, userID, passkeyID string) error {
			return env.Store.DeletePasskey(t.Context(), userID, passkeyID)
		},
		"account deleted": func(env *testEnv, userID, _ string) error {
			return env.Store.DeleteUser(t.Context(), userID)
		},
		"password reset": func(env *testEnv, userID, _ string) error {
			return env.Store.ChangePassword(t.Context(), userID, "", "new hash", "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, userID, d, p := foxWithPasskey(t, nil)
			visitor := env.Browser()
			env.Store.beforePasskeySession = func() {
				if err := remove(env, userID, p.ID); err != nil {
					t.Error(err)
				}
				env.Exec(`DELETE FROM auth_sessions`)
			}
			status, body, _ := visitor.passkeyLogin(d)
			wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
			visitor.wantMe(http.StatusUnauthorized)
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 0 {
				t.Errorf("%d sessions", n)
			}
		})
	}
}

// Once the session exists the person is signed in, whatever happens to the passkey's record. A
// passkey deleted at that moment is nothing the operator must know about; a fault is.
func TestPasskeyNotUpdatedAfterSignIn(t *testing.T) {
	for name, c := range map[string]struct {
		query  string
		logged bool
	}{
		"deleted": {`DELETE FROM auth_passkeys`, false},
		"fault":   {`CREATE TRIGGER no_more BEFORE UPDATE ON auth_passkeys BEGIN SELECT RAISE(ABORT, 'full'); END`, true},
	} {
		t.Run(name, func(t *testing.T) {
			var logs syncBuilder
			env, _, d, _ := foxWithPasskey(t, func(c *foxauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
			env.Store.beforeUpdatePasskey = func() { env.Exec(c.query) }
			visitor := env.Browser()
			if status, body, _ := visitor.passkeyLogin(d); status != http.StatusOK {
				t.Fatalf("sign-in: %d %s", status, body)
			}
			visitor.wantMe(http.StatusOK)
			if logged := logs.String() != ""; logged != c.logged {
				t.Errorf("logged %q, want a line: %v", logs.String(), c.logged)
			}
		})
	}
}

// Whoever stole the account may have added a passkey, so a reset removes them all. An ordinary
// change of the password keeps them.
func TestResetRemovesPasskeys(t *testing.T) {
	env, id, d, _ := foxWithPasskey(t, nil)
	if status, body, _ := env.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("change: %d %s", status, body)
	}
	if status, body, _ := env.Browser().passkeyLogin(d); status != http.StatusOK {
		t.Fatalf("passkey after a change of the password: %d %s", status, body)
	}
	if status, body, _ := env.Browser().resetPassword(env.resetToken(id), goodPassword); status != http.StatusNoContent {
		t.Fatalf("reset: %d %s", status, body)
	}
	status, body, _ := env.Browser().passkeyLogin(d)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_passkeys`); n != 0 {
		t.Errorf("%d passkeys left", n)
	}
}

// A counter that does not grow means the key may have been copied. It is worth a line in the log
// each time it happens, not a refusal.
func TestPasskeyCloneWarning(t *testing.T) {
	var logs syncBuilder
	env := newTestAuth(t, func(c *foxauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	d := newDevice()
	d.cred.Counter = 5
	p := env.addPasskey(d, "Key")
	for _, c := range []struct {
		counter  uint32
		warnings int
	}{{6, 0}, {6, 1}, {7, 1}, {3, 2}, {8, 2}} {
		d.cred.Counter = c.counter
		if status, body, _ := env.passkeyLogin(d); status != http.StatusOK {
			t.Fatalf("counter %d: %d %s", c.counter, status, body)
		}
		if n := strings.Count(logs.String(), "passkey="+p.ID); n != c.warnings {
			t.Errorf("counter %d: %d warnings, want %d: %s", c.counter, n, c.warnings, logs.String())
		}
	}
}

// A passkey made on one device and synced to others later: its flags change between sign-ins.
func TestSyncedPasskey(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	d := newDevice()
	d.auth.Options.BackupEligible = true
	env.addPasskey(d, "Cloud")
	for _, synced := range []bool{true, true, false} {
		d.auth.Options.BackupState = synced
		if status, body, _ := env.passkeyLogin(d); status != http.StatusOK {
			t.Fatalf("synced %v: %d %s", synced, status, body)
		}
		var flags int
		err := env.DB.QueryRow(`SELECT credential ->> '$.flags.backupState' FROM auth_passkeys`).Scan(&flags)
		if err != nil || (flags == 1) != synced {
			t.Errorf("stored backup state %v, %v, want %v", flags, err, synced)
		}
	}
}

func TestPasskeyBodyIsLimited(t *testing.T) {
	env, _, _, _ := foxWithPasskey(t, nil)
	env.beginPasskey()
	status, body, _ := env.Post(registerFinish, `{"id":"`+strings.Repeat("a", 64<<10)+`"}`)
	wantError(t, status, body, http.StatusBadRequest, "bad_request")
	env.beginPasskeyLogin()
	status, body, _ = env.Post(loginFinish, `{"id":"`+strings.Repeat("a", 64<<10)+`"}`)
	wantError(t, status, body, http.StatusBadRequest, "bad_request")
}

// Anybody can begin a sign-in, and each leaves a row behind. They go even where nobody signs in.
func TestAbandonedPasskeyLoginsAreRemoved(t *testing.T) {
	env := newTestAuth(t, nil)
	for range 5 {
		env.beginPasskeyLogin()
	}
	env.Clock.Advance(time.Hour)
	env.beginPasskeyLogin()
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 1 {
		t.Errorf("%d ceremonies stored, want only the last", n)
	}
}
