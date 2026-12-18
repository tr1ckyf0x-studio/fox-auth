package foxauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

const goodPassword = "correct horse battery"

// goodHash is the hash of goodPassword under the parameters newTestAuth uses.
var goodHash = sync.OnceValue(func() string {
	h, err := foxauth.CheapHash(goodPassword)
	if err != nil {
		panic(err)
	}
	return h
})

// AddPasswordUser stores a user whose password is goodPassword.
func (e *testEnv) AddPasswordUser(username, email string) string {
	e.t.Helper()
	return e.addUserWithHash(username, email, goodHash())
}

func (e *testEnv) addUserWithHash(username, email, hash string) string {
	e.t.Helper()
	id := foxauth.NewID()
	_, err := e.Store.CreateUser(e.t.Context(), foxauth.NewUser{
		User:         foxauth.User{ID: id, Username: username, Email: email, Role: foxauth.RoleUser, CreatedAt: e.Clock.Now()},
		PasswordHash: hash,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// Post sends a JSON body with the cookie jar and returns the status, the body and the headers.
func (e *testEnv) Post(path, body string) (int, string, http.Header) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodPost, e.Server.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.Client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func (e *testEnv) PostLogin(login, password string) (int, string, http.Header) {
	e.t.Helper()
	b, _ := json.Marshal(map[string]string{"login": login, "password": password})
	return e.Post("/api/auth/login", string(b))
}

// failVerify replaces the password check by one that counts and always says no.
func failVerify(env *testEnv) *atomic.Int32 {
	var n atomic.Int32
	env.Auth.SetVerify(func(string, string) (bool, bool, error) {
		n.Add(1)
		return false, false, nil
	})
	return &n
}

func TestLogin(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")

	status, body, h := env.PostLogin("otto", goodPassword)
	if status != http.StatusOK {
		t.Fatalf("login answered %d %s", status, body)
	}
	if h.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", h.Get("Cache-Control"))
	}
	var u map[string]any
	if err := json.Unmarshal([]byte(body), &u); err != nil {
		t.Fatal(err)
	}
	if u["username"] != "otto" || u["role"] != "user" || u["has_password"] != true || u["created_at"] != "2027-01-01T12:00:00Z" {
		t.Errorf("unexpected user: %s", body)
	}
	for _, k := range []string{"id", "username", "email", "email_confirmed", "display_name", "role", "has_password", "created_at"} {
		if _, ok := u[k]; !ok {
			t.Errorf("user has no %q", k)
		}
	}
	if strings.Contains(body, "argon2") {
		t.Error("the answer holds a password hash")
	}

	if status, body := env.Get("/whoami"); status != http.StatusOK || body != "otto" {
		t.Errorf("after login /whoami = %d %q", status, body)
	}
	status, body = env.Get("/api/auth/me")
	if status != http.StatusOK || !strings.Contains(body, `"username":"otto"`) {
		t.Errorf("/me = %d %s", status, body)
	}
}

func TestLoginByEmail(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.Identifier = foxauth.ByEmail })
	env.AddPasswordUser("", "otto@example.com")
	env.AddPasswordUser("other", "")

	if status, body, _ := env.PostLogin(" Otto@Example.com", goodPassword); status != http.StatusOK {
		t.Fatalf("login by email answered %d %s", status, body)
	}
	// In email mode a username is not a login, even a real one.
	if status, body, _ := env.PostLogin("other", goodPassword); status != http.StatusUnauthorized {
		t.Fatalf("username in email mode answered %d %s", status, body)
	}
}

func TestLoginForgivesCaseAndSpaces(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	if status, body, _ := env.PostLogin("Otto ", goodPassword); status != http.StatusOK {
		t.Fatalf("answered %d %s", status, body)
	}
}

func TestLoginSameAnswer(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	env.AddUser("oidc", foxauth.RoleUser) // no password: signs in elsewhere

	var checks atomic.Int32
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) {
		checks.Add(1)
		return foxauth.CheapVerify(hash, password)
	})

	var want string
	for _, tc := range []struct{ name, login, password string }{
		{"wrong password", "otto", "wrong password!"},
		{"unknown user", "nobody", goodPassword},
		{"no password", "oidc", goodPassword},
		{"not a username", "no body!", goodPassword},
	} {
		before := checks.Load()
		status, body, _ := env.PostLogin(tc.login, tc.password)
		if status != http.StatusUnauthorized || body != `{"error":"invalid_credentials"}`+"\n" {
			t.Errorf("%s: %d %q", tc.name, status, body)
		}
		if want == "" {
			want = body
		}
		if body != want {
			t.Errorf("%s: answer differs: %q", tc.name, body)
		}
		if got := checks.Load() - before; got != 1 {
			t.Errorf("%s: %d password checks, want 1", tc.name, got)
		}
	}
}

func TestLoginBadRequests(t *testing.T) {
	env := newTestAuth(t, nil)
	for name, body := range map[string]string{
		"not JSON":      "login=otto",
		"unknown field": `{"login":"a","password":"b","admin":true}`,
		"two values":    `{"login":"a","password":"b"}{}`,
		"stray brace":   `{"login":"a"}}`,
		"stray bracket": `{"login":"a"}] junk`,
		"too big":       `{"login":"a","password":"` + strings.Repeat("x", 70<<10) + `"}`,
	} {
		status, got, _ := env.Post("/api/auth/login", body)
		if status != http.StatusBadRequest || got != `{"error":"bad_request"}`+"\n" {
			t.Errorf("%s: %d %q", name, status, got)
		}
	}
}

func TestLoginLimitPerAccount(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	failVerify(env)

	for i := range 10 {
		if status, _, _ := env.PostLogin("otto", "wrong password!"); status != http.StatusUnauthorized {
			t.Fatalf("failure %d answered %d", i+1, status)
		}
	}
	env.Auth.SetVerify(foxauth.CheapVerify)
	status, body, h := env.PostLogin("otto", goodPassword)
	if status != http.StatusTooManyRequests || body != `{"error":"too_many_attempts"}`+"\n" {
		t.Fatalf("right password after 10 failures: %d %q", status, body)
	}
	if h.Get("Retry-After") != "900" {
		t.Errorf("Retry-After = %q, want 900", h.Get("Retry-After"))
	}
	// The spelling does not matter, and an account that does not exist is limited the same way,
	// so the answer says nothing about which accounts exist.
	if status, _, _ := env.PostLogin(" OTTO", goodPassword); status != http.StatusTooManyRequests {
		t.Errorf("another spelling answered %d", status)
	}

	env.Clock.Advance(15 * time.Minute)
	if status, body, _ := env.PostLogin("otto", goodPassword); status != http.StatusOK {
		t.Fatalf("after 15 minutes: %d %s", status, body)
	}
}

func TestLoginLimitCoversUnknownAccounts(t *testing.T) {
	env := newTestAuth(t, nil)
	failVerify(env)
	for range 10 {
		env.PostLogin("nobody", "wrong password!")
	}
	if status, _, _ := env.PostLogin("nobody", "wrong password!"); status != http.StatusTooManyRequests {
		t.Fatalf("unknown account answered %d", status)
	}
}

func TestLoginLimitPerAddress(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	checks := failVerify(env)

	for i := range 30 {
		if status, _, _ := env.PostLogin(fmt.Sprintf("user%d", i), "wrong password!"); status != http.StatusUnauthorized {
			t.Fatalf("failure %d answered %d", i+1, status)
		}
	}
	before := checks.Load()
	status, body, h := env.PostLogin("otto", goodPassword)
	if status != http.StatusTooManyRequests || body != `{"error":"too_many_attempts"}`+"\n" || h.Get("Retry-After") == "" {
		t.Fatalf("31st attempt: %d %q %v", status, body, h)
	}
	if checks.Load() != before {
		t.Error("a refused request still hashed a password")
	}

	env.Clock.Advance(15 * time.Minute)
	env.Auth.SetVerify(foxauth.CheapVerify)
	if status, body, _ := env.PostLogin("otto", goodPassword); status != http.StatusOK {
		t.Fatalf("after 15 minutes: %d %s", status, body)
	}
}

func TestLoginSuccessesDoNotCountAgainstTheAddress(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) { return password == goodPassword, false, nil })

	for i := range 100 { // a shared office address, or a script that signs in over and over
		if status, body, _ := env.PostLogin("otto", goodPassword); status != http.StatusOK {
			t.Fatalf("sign-in %d answered %d %s", i+1, status, body)
		}
	}
}

func TestLoginSuccessClearsTheAccountCount(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) { return password == goodPassword, false, nil })

	for range 9 {
		env.PostLogin("otto", "wrong password!")
	}
	env.PostLogin("otto", goodPassword)
	for i := range 9 {
		if status, _, _ := env.PostLogin("otto", "wrong password!"); status != http.StatusUnauthorized {
			t.Fatalf("failure %d after a success answered %d", i+1, status)
		}
	}
}

// Counting only after the check would let a burst of parallel guesses all pass together.
func TestLoginLimitHoldsInParallel(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	checks := failVerify(env)

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { env.PostLogin("otto", "wrong password!") })
	}
	wg.Wait()
	if n := checks.Load(); n > 10 {
		t.Fatalf("%d guesses reached the password check, at most 10 may", n)
	}
}

func TestLoginUpgradesOldHash(t *testing.T) {
	env := newTestAuth(t, nil)
	env.Auth.UseRealHashes()
	// Parameters of an older release: a quarter of today's memory and one pass.
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte(goodPassword), salt, 1, 16*1024, 1, 32)
	enc := base64.RawStdEncoding
	old := fmt.Sprintf("$argon2id$v=19$m=16384,t=1,p=1$%s$%s", enc.EncodeToString(salt), enc.EncodeToString(key))
	id := env.addUserWithHash("otto", "", old)

	if status, body, _ := env.PostLogin("otto", goodPassword); status != http.StatusOK {
		t.Fatalf("login with the old hash answered %d %s", status, body)
	}
	now, err := env.Store.PasswordHash(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if now == old {
		t.Fatal("the old hash stayed")
	}
	if ok, outdated, err := foxauth.VerifyPassword(now, goodPassword); err != nil || !ok || outdated {
		t.Fatalf("new hash: ok=%v outdated=%v err=%v", ok, outdated, err)
	}
}

func TestLoginEndsTheOldSession(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("otto", "")
	env.Login(id)
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 1 {
		t.Fatalf("%d sessions before", n)
	}
	if status, body, _ := env.PostLogin("otto", goodPassword); status != http.StatusOK {
		t.Fatalf("login answered %d %s", status, body)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 1 {
		t.Fatalf("%d sessions after, want the new one only", n)
	}
}

func TestLogoutEndsSession(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	env.PostLogin("otto", goodPassword)

	var cookie *http.Cookie
	for _, c := range env.Client.Jar.Cookies(mustURL(t, env.Server.URL)) {
		cookie = c
	}
	if cookie == nil {
		t.Fatal("no cookie after login")
	}

	status, body, h := env.Post("/api/auth/logout", "")
	if status != http.StatusNoContent || body != "" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("logout: %d %q %v", status, body, h)
	}
	if status, _ := env.Get("/private"); status != http.StatusUnauthorized {
		t.Errorf("cookie jar still signed in: %d", status)
	}

	// The old cookie itself is dead, not merely removed from the browser.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, env.Server.URL+"/api/auth/me", nil)
	req.AddCookie(cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old cookie answered %d", resp.StatusCode)
	}
}

func TestLogoutWithoutSession(t *testing.T) {
	env := newTestAuth(t, nil)
	if status, _, _ := env.Post("/api/auth/logout", ""); status != http.StatusNoContent {
		t.Fatalf("logout as a visitor answered %d", status)
	}
}

func TestMeNeedsSignIn(t *testing.T) {
	env := newTestAuth(t, nil)
	status, body := env.Get("/api/auth/me")
	if status != http.StatusUnauthorized || body != `{"error":"unauthorized"}`+"\n" {
		t.Fatalf("%d %q", status, body)
	}
}

func TestConfigRoute(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) {
		c.Registration = foxauth.InviteOnly
		c.OIDC = &foxauth.OIDCConfig{Name: "Example SSO", Issuer: "https://sso.example.com", ClientID: "id"}
	})
	status, body := env.Get("/api/auth/config")
	want := `{"identifier":"username","registration":"invite","oidc":{"name":"Example SSO"},"email":true}` + "\n"
	if status != http.StatusOK || body != want {
		t.Fatalf("%d %q", status, body)
	}

	env = newTestAuth(t, func(c *foxauth.Config) { c.Mailer = nil })
	_, body = env.Get("/api/auth/config")
	want = `{"identifier":"username","registration":"closed","oidc":null,"email":false}` + "\n"
	if body != want {
		t.Fatalf("%q", body)
	}
}

func TestUnknownRoutesAnswerJSON(t *testing.T) {
	env := newTestAuth(t, nil)

	status, body := env.Get("/api/auth/nothing")
	if status != http.StatusNotFound || body != `{"error":"not_found"}`+"\n" {
		t.Errorf("unknown route: %d %q", status, body)
	}
	status, body, h := env.Post("/api/auth/config", "")
	if status != http.StatusMethodNotAllowed || body != `{"error":"method_not_allowed"}`+"\n" || h.Get("Allow") == "" {
		t.Errorf("wrong method: %d %q %v", status, body, h)
	}
	if h.Get("Cache-Control") != "no-store" || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", h)
	}
}

func TestStoreFailureIsInternal(t *testing.T) {
	var logs syncBuilder
	env := newTestAuth(t, func(c *foxauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	env.Store.failSessionUser.Store(true)
	env.Client.Jar.SetCookies(mustURL(t, env.Server.URL), []*http.Cookie{{Name: "foxauth", Value: "x"}})
	status, body := env.Get("/api/auth/me")
	if status != http.StatusInternalServerError || body != `{"error":"internal"}`+"\n" {
		t.Fatalf("%d %q", status, body)
	}
	if !strings.Contains(logs.String(), "unexpected EOF") {
		t.Errorf("the cause was not logged: %q", logs.String())
	}
}

// syncBuilder is a log destination the server's goroutines and the test may use together.
type syncBuilder struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *syncBuilder) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *syncBuilder) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

func TestRouteWildcards(t *testing.T) {
	env := newTestAuth(t, nil)
	env.Auth.Route("GET /things/{id}", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.PathValue("id"))
	})
	if status, body := env.Get("/api/auth/things/42"); status != http.StatusOK || body != "42" {
		t.Fatalf("%d %q", status, body)
	}
}

// Served alone, without the service's own Middleware, Handler must still know who is signed in
// and refuse cross-site requests.
func TestHandlerWrapsItselfInMiddleware(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	srv := httptest.NewServer(env.Auth.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	do := func(method, path, body string, header ...string) (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		for i := 0; i < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if status, body := do("POST", "/api/auth/login", `{"login":"otto","password":"`+goodPassword+`"}`); status != http.StatusOK {
		t.Fatalf("login: %d %s", status, body)
	}
	if status, body := do("GET", "/api/auth/me", ""); status != http.StatusOK || !strings.Contains(body, `"otto"`) {
		t.Fatalf("me: %d %s", status, body)
	}
	status, body := do("POST", "/api/auth/logout", "", "Sec-Fetch-Site", "cross-site")
	if status != http.StatusForbidden || body != `{"error":"cross_site"}`+"\n" {
		t.Fatalf("cross-site logout: %d %q", status, body)
	}
}

func TestLoginRefusedByAccountKeepsTheAddressAllowance(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	env.AddPasswordUser("anna", "")
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) { return password == goodPassword, false, nil })
	for range 10 {
		env.PostLogin("otto", "wrong password!")
	}
	for range 100 { // far more than the address allowance of 30
		if status, _, _ := env.PostLogin("otto", goodPassword); status != http.StatusTooManyRequests {
			t.Fatalf("locked account answered %d", status)
		}
	}
	if status, body, _ := env.PostLogin("anna", goodPassword); status != http.StatusOK {
		t.Fatalf("someone else behind the address: %d %s", status, body)
	}
}

func TestLoginFaultGivesAttemptsBack(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("otto", "")
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) { return password == goodPassword, false, nil })
	env.DB.Exec(`DROP TABLE auth_sessions`) // creating a session now fails
	for range 15 {
		if status, _, _ := env.PostLogin("otto", goodPassword); status != http.StatusInternalServerError {
			t.Fatalf("answered %d, want 500", status)
		}
	}
}

func TestLoginKeepsTheOldSessionWhenTheNewOneFails(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("otto", "")
	env.Login(id)
	env.DB.Exec(`CREATE TRIGGER no_more BEFORE INSERT ON auth_sessions BEGIN SELECT RAISE(ABORT, 'full'); END`)
	if status, _, _ := env.PostLogin("otto", goodPassword); status != http.StatusInternalServerError {
		t.Fatalf("answered %d, want 500", status)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 1 {
		t.Fatalf("%d sessions, the old one should stay", n)
	}
}

func TestFailAnswers500AndLogs(t *testing.T) {
	var logs syncBuilder
	env := newTestAuth(t, func(c *foxauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	rec := httptest.NewRecorder()
	env.Auth.Fail(rec, httptest.NewRequest("GET", "/", nil), "do a thing", io.ErrUnexpectedEOF)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != `{"error":"internal"}`+"\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
	if !strings.Contains(logs.String(), "do a thing") || !strings.Contains(logs.String(), "unexpected EOF") {
		t.Errorf("log: %q", logs.String())
	}
}

// A visitor who leaves while waiting for a hash must not keep a place in the queue, and has not guessed
// anything: no password was checked.
func TestLeavingTheQueueForAHash(t *testing.T) {
	var logs syncBuilder
	env := newTestAuth(t, func(c *foxauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	cookie := env.Client.Jar.Cookies(mustURL(t, env.Server.URL))[0]

	for _, c := range []struct{ path, body string }{
		{"/api/auth/login", `{"login": "fox", "password": "wrong password"}`},
		{"/api/auth/password", `{"current": "wrong password", "new": "another long password"}`},
	} {
		release := foxauth.HoldHashSlots()
		for range 35 { // more than either limit
			ctx, leave := context.WithCancel(t.Context())
			env.Store.afterPasswordHash = leave // the request ends when only the hash is missing
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, c.path, strings.NewReader(c.body))
			req.AddCookie(cookie)
			done := make(chan struct{})
			rec := httptest.NewRecorder()
			go func() {
				defer close(done)
				env.Auth.Handler().ServeHTTP(rec, req)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				release()
				t.Fatalf("%s still waits", c.path)
			}
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s answered %d %s", c.path, rec.Code, rec.Body)
			}
		}
		release()
		env.Store.afterPasswordHash = nil
	}
	if logs.String() != "" {
		t.Errorf("log = %q", logs.String())
	}
	if status, body, _ := env.PostLogin("fox", goodPassword); status != http.StatusOK {
		t.Errorf("afterwards the right password answered %d %s", status, body)
	}
}
