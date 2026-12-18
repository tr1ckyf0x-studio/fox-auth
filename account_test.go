package foxauth_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

const newPassword = "another long password"

// Send makes a request with the cookie jar and returns the status, the body and the headers.
func (e *testEnv) Send(method, path, body string) (int, string, http.Header) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), method, e.Server.URL+path, strings.NewReader(body))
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

// Browser is the same service seen by another person's browser: its own cookie jar.
func (e *testEnv) Browser() *testEnv {
	e.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	other := *e
	other.Client = &http.Client{Jar: jar}
	return &other
}

// SignIn signs this browser in by password (goodPassword).
func (e *testEnv) SignIn(username string) {
	e.t.Helper()
	if status, body, _ := e.PostLogin(username, goodPassword); status != http.StatusOK {
		e.t.Fatalf("sign-in of %s answered %d %s", username, status, body)
	}
}

func (e *testEnv) changePassword(current, next string) (int, string, http.Header) {
	e.t.Helper()
	b, _ := json.Marshal(map[string]string{"current": current, "new": next})
	return e.Post("/api/auth/password", string(b))
}

func (e *testEnv) resetPassword(token, next string) (int, string, http.Header) {
	e.t.Helper()
	b, _ := json.Marshal(map[string]string{"token": token, "new": next})
	return e.Post("/api/auth/password/reset", string(b))
}

func (e *testEnv) resetToken(userID string) string {
	e.t.Helper()
	link, err := e.Auth.ResetLink(e.t.Context(), userID)
	if err != nil {
		e.t.Fatal(err)
	}
	return tokenOf(e.t, link)
}

func (e *testEnv) wantMe(status int) {
	e.t.Helper()
	if got, body := e.Get("/api/auth/me"); got != status {
		e.t.Fatalf("/me answered %d %s, want %d", got, body, status)
	}
}

func TestChangePassword(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	here, there := env.Browser(), env.Browser()
	here.SignIn("fox")
	there.SignIn("fox")

	status, body, _ := here.changePassword("not the password", newPassword)
	wantError(t, status, body, http.StatusForbidden, "wrong_password")
	there.wantMe(http.StatusOK) // a refused change ends nothing

	if status, body, _ := here.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	here.wantMe(http.StatusOK)
	there.wantMe(http.StatusUnauthorized)

	fresh := env.Browser()
	if status, _, _ := fresh.PostLogin("fox", goodPassword); status != http.StatusUnauthorized {
		t.Errorf("old password answered %d", status)
	}
	if status, _, _ := fresh.PostLogin("fox", newPassword); status != http.StatusOK {
		t.Errorf("new password answered %d", status)
	}
}

func TestChangePasswordRules(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")

	// A new password the policy refuses is no guess at the old one: nothing is counted.
	for range 12 {
		status, body, _ := env.changePassword(goodPassword, "short")
		wantError(t, status, body, http.StatusBadRequest, "password_too_short")
	}
	status, body, _ := env.changePassword(goodPassword, strings.Repeat("x", 300))
	wantError(t, status, body, http.StatusBadRequest, "password_too_long")
	if status, _, _ := env.Browser().PostLogin("fox", goodPassword); status != http.StatusOK {
		t.Fatalf("the password changed anyway: %d", status)
	}
	if status, body, _ := env.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
}

func TestChangePasswordNeedsSignInAndAPassword(t *testing.T) {
	env := newTestAuth(t, nil)
	status, body, _ := env.changePassword(goodPassword, newPassword)
	wantError(t, status, body, http.StatusUnauthorized, "unauthorized")

	env.Login(env.AddUser("oidc", foxauth.RoleUser)) // an account without a password
	status, body, _ = env.changePassword("", newPassword)
	wantError(t, status, body, http.StatusConflict, "no_password")
}

// Guessing the current password from a stolen session is as limited as guessing it at sign-in,
// and by the same count.
func TestChangePasswordIsLimitedLikeSignIn(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")

	for i := range 10 {
		status, body, _ := env.changePassword("wrong"+fmt.Sprint(i), newPassword)
		wantError(t, status, body, http.StatusForbidden, "wrong_password")
	}
	status, body, hdr := env.changePassword(goodPassword, newPassword)
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	// The count is the account's, so a sign-in is locked out as well.
	if status, _, _ := env.Browser().PostLogin("fox", goodPassword); status != http.StatusTooManyRequests {
		t.Errorf("sign-in answered %d", status)
	}
	env.Clock.Advance(15 * time.Minute)
	if status, body, _ := env.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("after the window: %d %s", status, body)
	}
}

func TestChangePasswordRightPasswordClearsTheCount(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	for range 9 {
		env.changePassword("wrong", newPassword)
	}
	if status, body, _ := env.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	for range 9 { // the nine are forgotten: nine more are still not a lock-out
		env.changePassword("wrong", goodPassword)
	}
	if status, body, _ := env.changePassword(newPassword, goodPassword); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
}

func TestResetLink(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	signedIn := env.Browser()
	signedIn.SignIn("fox")

	link, err := env.Auth.ResetLink(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	token := tokenOf(t, link)
	if want := foxauth.FragmentLink("http://localhost", "/reset", token); link != want {
		t.Fatalf("link = %q, want %q", link, want)
	}

	visitor := env.Browser()
	status, body, hdr := visitor.resetPassword(token, newPassword)
	if status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	if len(hdr.Values("Set-Cookie")) != 0 {
		t.Error("a reset must not sign the person in")
	}
	signedIn.wantMe(http.StatusUnauthorized) // every session ends
	if status, _, _ := visitor.PostLogin("fox", newPassword); status != http.StatusOK {
		t.Errorf("new password answered %d", status)
	}

	status, body, _ = env.Browser().resetPassword(token, "yet another password")
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

func TestResetLinkLivesFor24Hours(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")

	token := env.resetToken(id)
	env.Clock.Advance(24*time.Hour - time.Second)
	if status, body, _ := env.resetPassword(token, newPassword); status != http.StatusNoContent {
		t.Fatalf("just before: %d %s", status, body)
	}
	expired := env.resetToken(id)
	env.Clock.Advance(24 * time.Hour)
	status, body, _ := env.resetPassword(expired, newPassword)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

func TestNewerResetLinkKillsTheOlder(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	older := env.resetToken(id)
	newer := env.resetToken(id)
	status, body, _ := env.resetPassword(older, newPassword)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
	if status, body, _ := env.resetPassword(newer, newPassword); status != http.StatusNoContent {
		t.Fatalf("newer: %d %s", status, body)
	}
}

// A password the policy refuses must not burn the link the person was sent.
func TestResetPolicyComesBeforeTheToken(t *testing.T) {
	env := newTestAuth(t, nil)
	token := env.resetToken(env.AddPasswordUser("fox", ""))
	status, body, _ := env.resetPassword(token, "short")
	wantError(t, status, body, http.StatusBadRequest, "password_too_short")
	if status, body, _ := env.resetPassword(token, newPassword); status != http.StatusNoContent {
		t.Fatalf("the link was burned: %d %s", status, body)
	}
}

func TestResetHashesBeforeTakingTheToken(t *testing.T) {
	env := newTestAuth(t, nil)
	token := env.resetToken(env.AddPasswordUser("fox", ""))
	env.Auth.SetHash(func(string) (string, error) { return "", errors.New("no memory") })
	if status, _, _ := env.resetPassword(token, newPassword); status != http.StatusInternalServerError {
		t.Fatalf("answered %d", status)
	}
	env.Auth.SetHash(foxauth.HashPassword)
	if status, body, _ := env.resetPassword(token, newPassword); status != http.StatusNoContent {
		t.Fatalf("a failed hash burned the link: %d %s", status, body)
	}
}

func TestResetWithUnknownTokens(t *testing.T) {
	env := newTestAuth(t, nil)
	for _, token := range []string{"", "nonsense", foxauth.NewSecret()} {
		status, body, _ := env.resetPassword(token, newPassword)
		wantError(t, status, body, http.StatusNotFound, "link_invalid")
	}
}

func TestResetIsLimitedPerAddress(t *testing.T) {
	env := newTestAuth(t, nil)
	for range 30 {
		status, body, _ := env.resetPassword(foxauth.NewSecret(), newPassword)
		wantError(t, status, body, http.StatusNotFound, "link_invalid")
	}
	status, body, hdr := env.resetPassword(foxauth.NewSecret(), newPassword)
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	env.Clock.Advance(15 * time.Minute)
	status, body, _ = env.resetPassword(foxauth.NewSecret(), newPassword)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

// A reset would go around the second factor of an account that signs in elsewhere.
func TestNoResetForExternalAccount(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddUser("oidc", foxauth.RoleUser)
	if link, err := env.Auth.ResetLink(t.Context(), id); !errors.Is(err, foxauth.ErrNoPassword) || link != "" {
		t.Fatalf("got %q, %v", link, err)
	}
	if _, err := env.Auth.ResetLink(t.Context(), "nobody"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
}

func TestSessionsList(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	other := env.Browser()
	other.SignIn("fox")
	env.Clock.Advance(time.Minute)
	here := env.Browser()
	here.SignIn("fox")
	// A row that has expired but not yet been swept is not shown.
	err := env.Store.CreateSession(t.Context(), id, foxauth.Session{
		ID: "expired", CreatedAt: env.Clock.Now().Add(-48 * time.Hour), LastSeen: env.Clock.Now(), ExpiresAt: env.Clock.Now().Add(-time.Second),
	}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}

	status, body, _ := here.Send(http.MethodGet, "/api/auth/sessions", "")
	if status != http.StatusOK {
		t.Fatalf("answered %d %s", status, body)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d sessions: %s", len(list), body)
	}
	if list[0]["current"] != true || list[1]["current"] != false {
		t.Errorf("newest first, the current one is this browser's: %s", body)
	}
	for _, key := range []string{"id", "user_agent", "created_at", "last_seen", "expires_at", "current"} {
		if _, ok := list[0][key]; !ok {
			t.Errorf("no %q in %s", key, body)
		}
	}
	if len(list[0]) != 6 {
		t.Errorf("unexpected fields: %s", body)
	}
	if want := env.Clock.Now().UTC().Format(time.RFC3339); list[0]["created_at"] != want {
		t.Errorf("created_at = %v, want %s", list[0]["created_at"], want)
	}
}

func TestSessionsAreOwnOnly(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.AddPasswordUser("cat", "")
	fox, cat := env.Browser(), env.Browser()
	fox.SignIn("fox")
	cat.SignIn("cat")

	_, body, _ := fox.Send(http.MethodGet, "/api/auth/sessions", "")
	var list []struct{ ID string }
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list) != 1 {
		t.Fatalf("%s: %v", body, err)
	}
	status, body, _ := cat.Send(http.MethodDelete, "/api/auth/sessions/"+list[0].ID, "")
	wantError(t, status, body, http.StatusNotFound, "not_found")
	fox.wantMe(http.StatusOK)
}

func TestEndAnotherSession(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	here, there := env.Browser(), env.Browser()
	here.SignIn("fox")
	there.SignIn("fox")
	_, body, _ := here.Send(http.MethodGet, "/api/auth/sessions", "")
	var list []struct {
		ID      string
		Current bool
	}
	_ = json.Unmarshal([]byte(body), &list)
	for _, s := range list {
		if !s.Current {
			if status, body, _ := here.Send(http.MethodDelete, "/api/auth/sessions/"+s.ID, ""); status != http.StatusNoContent {
				t.Fatalf("answered %d %s", status, body)
			}
		}
	}
	there.wantMe(http.StatusUnauthorized)
	here.wantMe(http.StatusOK)
}

func TestEndTheCurrentSessionClearsTheCookie(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	_, body, _ := env.Send(http.MethodGet, "/api/auth/sessions", "")
	var list []struct{ ID string }
	_ = json.Unmarshal([]byte(body), &list)

	status, _, hdr := env.Send(http.MethodDelete, "/api/auth/sessions/"+list[0].ID, "")
	if status != http.StatusNoContent {
		t.Fatalf("answered %d", status)
	}
	cleared := false
	for _, c := range (&http.Response{Header: hdr}).Cookies() {
		cleared = cleared || (c.Name == "foxauth" && c.MaxAge < 0)
	}
	if !cleared {
		t.Errorf("cookie not cleared: %v", hdr.Values("Set-Cookie"))
	}
	env.wantMe(http.StatusUnauthorized)
}

func TestRevokeOthers(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.AddPasswordUser("cat", "")
	here, there, cat := env.Browser(), env.Browser(), env.Browser()
	here.SignIn("fox")
	there.SignIn("fox")
	cat.SignIn("cat")
	if status, body, _ := here.Send(http.MethodPost, "/api/auth/sessions/revoke-others", ""); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	here.wantMe(http.StatusOK)
	there.wantMe(http.StatusUnauthorized)
	cat.wantMe(http.StatusOK)
}

func TestSessionRoutesNeedSignIn(t *testing.T) {
	env := newTestAuth(t, nil)
	for _, r := range [][2]string{
		{http.MethodGet, "/api/auth/sessions"},
		{http.MethodDelete, "/api/auth/sessions/x"},
		{http.MethodPost, "/api/auth/sessions/revoke-others"},
	} {
		status, body, _ := env.Send(r[0], r[1], "")
		if status != http.StatusUnauthorized {
			t.Errorf("%s %s answered %d %s", r[0], r[1], status, body)
		}
	}
}

// A reset that finishes while a password change is being prepared must not be undone by it:
// the change was checked against the old password, which is gone.
func TestResetDuringPasswordChangeIsNotUndone(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	attacker := env.Browser()
	attacker.SignIn("fox")

	const resetPassword = "chosen by the owner"
	once := false
	env.Auth.SetHash(func(p string) (string, error) {
		if !once { // the first hash is the change's own, prepared after the old password was checked
			once = true
			token := env.resetToken(id)
			if status, body, _ := env.Browser().resetPassword(token, resetPassword); status != http.StatusNoContent {
				t.Errorf("reset answered %d %s", status, body)
			}
		}
		return foxauth.HashPassword(p)
	})

	status, body, _ := attacker.changePassword(goodPassword, "the loop password")
	wantError(t, status, body, http.StatusForbidden, "wrong_password")

	fresh := env.Browser()
	if status, _, _ := fresh.PostLogin("fox", "the loop password"); status != http.StatusUnauthorized {
		t.Errorf("the loop's password works: %d", status)
	}
	if status, _, _ := fresh.PostLogin("fox", resetPassword); status != http.StatusOK {
		t.Errorf("the reset's password answered %d", status)
	}
}

// A sign-in that checked the old password before a reset must not leave a live session.
func TestResetDuringSignInLeavesNoSession(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	once := false
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) {
		ok, outdated, err := foxauth.VerifyPassword(hash, password)
		if !once {
			once = true
			token := env.resetToken(id)
			if status, body, _ := env.Browser().resetPassword(token, newPassword); status != http.StatusNoContent {
				t.Errorf("reset answered %d %s", status, body)
			}
		}
		return ok, outdated, err
	})

	status, body, hdr := env.Browser().PostLogin("fox", goodPassword)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	if len(hdr.Values("Set-Cookie")) != 0 {
		t.Error("a cookie was set")
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 0 {
		t.Fatalf("%d sessions exist", n)
	}
}

// The same when the sign-in also rehashes an outdated hash: the rehash finds the hash replaced.
func TestResetDuringSignInWithOutdatedHash(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addUserWithHash("fox", "", goodHash())
	once := false
	env.Auth.SetVerify(func(hash, password string) (bool, bool, error) {
		ok, _, err := foxauth.VerifyPassword(hash, password)
		if !once {
			once = true
			token := env.resetToken(id)
			env.Browser().resetPassword(token, newPassword)
		}
		return ok, true, err // pretend the stored hash is outdated
	})
	status, body, _ := env.Browser().PostLogin("fox", goodPassword)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 0 {
		t.Fatalf("%d sessions exist", n)
	}
}

func TestResetClearsTheAttemptCount(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	for range 10 {
		env.Browser().PostLogin("fox", "wrong")
	}
	if status, _, _ := env.Browser().PostLogin("fox", goodPassword); status != http.StatusTooManyRequests {
		t.Fatalf("not locked: %d", status)
	}
	if status, body, _ := env.Browser().resetPassword(env.resetToken(id), newPassword); status != http.StatusNoContent {
		t.Fatalf("reset: %d %s", status, body)
	}
	if status, body, _ := env.Browser().PostLogin("fox", newPassword); status != http.StatusOK {
		t.Fatalf("sign-in after the reset answered %d %s", status, body)
	}
}

func TestChangePasswordEndsOutstandingResetLink(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	token := env.resetToken(id)
	if status, body, _ := env.changePassword(goodPassword, newPassword); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	status, body, _ := env.Browser().resetPassword(token, "a third long password")
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}
