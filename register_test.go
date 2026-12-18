package foxauth_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

func withMode(mode foxauth.Registration) func(*foxauth.Config) {
	return func(c *foxauth.Config) { c.Registration = mode }
}

// tokenOf takes the secret out of a link ("https://host/path#token=...").
func tokenOf(t *testing.T, link string) string {
	t.Helper()
	_, token, ok := strings.Cut(link, "#token=")
	if !ok || token == "" {
		t.Fatalf("link %q carries no token", link)
	}
	return token
}

// newInvite makes an invite as the service itself would and returns its token.
func (e *testEnv) newInvite(in foxauth.NewInvite) (foxauth.Invite, string) {
	e.t.Helper()
	inv, link, err := e.Auth.CreateInvite(e.t.Context(), foxauth.User{}, in)
	if err != nil {
		e.t.Fatal(err)
	}
	return inv, tokenOf(e.t, link)
}

// Register posts a registration. Fields left out of the map are left out of the body.
func (e *testEnv) Register(fields map[string]string) (int, string, http.Header) {
	e.t.Helper()
	b, _ := json.Marshal(fields)
	return e.Post("/api/auth/register", string(b))
}

func reg(token, username string) map[string]string {
	return map[string]string{"token": token, "username": username, "password": goodPassword}
}

// errorCode reads the "error" of a JSON answer.
func errorCode(t *testing.T, body string) string {
	t.Helper()
	var v struct{ Error string }
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("body %q is not JSON: %v", body, err)
	}
	return v.Error
}

func wantError(t *testing.T, status int, body string, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus || errorCode(t, body) != wantCode {
		t.Fatalf("answered %d %s, want %d %q", status, body, wantStatus, wantCode)
	}
}

func TestRegistrationModes(t *testing.T) {
	t.Run("open works without a token", func(t *testing.T) {
		env := newTestAuth(t, withMode(foxauth.Open))
		status, body, _ := env.Register(reg("", "fox"))
		if status != http.StatusCreated {
			t.Fatalf("answered %d %s", status, body)
		}
		var u struct{ Username, Role string }
		json.Unmarshal([]byte(body), &u)
		if u.Username != "fox" || u.Role != "user" {
			t.Errorf("user = %+v", u)
		}
		// The answer signs the new user in.
		if status, body := env.Get("/whoami"); status != 200 || body != "fox" {
			t.Errorf("whoami: %d %q", status, body)
		}
	})
	t.Run("open with a token uses its role", func(t *testing.T) {
		env := newTestAuth(t, withMode(foxauth.Open))
		_, token := env.newInvite(foxauth.NewInvite{Role: foxauth.RoleAdmin})
		if status, body, _ := env.Register(reg(token, "boss")); status != http.StatusCreated || !strings.Contains(body, `"role":"admin"`) {
			t.Fatalf("answered %d %s", status, body)
		}
	})
	t.Run("open with a bad token is refused", func(t *testing.T) {
		env := newTestAuth(t, withMode(foxauth.Open))
		status, body, _ := env.Register(reg("nonsense", "fox"))
		wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	})
	t.Run("invite mode needs a token", func(t *testing.T) {
		env := newTestAuth(t, withMode(foxauth.InviteOnly))
		status, body, _ := env.Register(reg("", "fox"))
		wantError(t, status, body, http.StatusForbidden, "invite_required")
		_, token := env.newInvite(foxauth.NewInvite{})
		if status, body, _ := env.Register(reg(token, "fox")); status != http.StatusCreated {
			t.Fatalf("with a token: %d %s", status, body)
		}
	})
	t.Run("closed refuses even with a token", func(t *testing.T) {
		env := newTestAuth(t, nil) // the default is Closed
		status, body, _ := env.Register(reg("", "fox"))
		wantError(t, status, body, http.StatusForbidden, "registration_closed")
		_, token := env.newInvite(foxauth.NewInvite{})
		status, body, _ = env.Register(reg(token, "fox"))
		wantError(t, status, body, http.StatusForbidden, "registration_closed")
		status, body, _ = env.Register(reg("nonsense", "fox"))
		wantError(t, status, body, http.StatusForbidden, "registration_closed")
	})
	t.Run("closed accepts a setup link", func(t *testing.T) {
		env := newTestAuth(t, nil)
		link, err := env.Auth.SetupLink(t.Context())
		if err != nil || link == "" {
			t.Fatalf("link %q, %v", link, err)
		}
		if status, body, _ := env.Register(reg(tokenOf(t, link), "root")); status != http.StatusCreated {
			t.Fatalf("answered %d %s", status, body)
		}
	})
}

func TestRegisterInput(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	cases := []struct {
		name   string
		fields map[string]string
		status int
		code   string
	}{
		{"bad username", reg("", "x"), 400, "invalid_username"},
		{"no username", reg("", ""), 400, "invalid_username"},
		{"non-ASCII username", reg("", "fоx"), 400, "invalid_username"}, // Cyrillic о
		{"bad email", map[string]string{"username": "fox", "email": "nope", "password": goodPassword}, 400, "invalid_email"},
		{"short password", map[string]string{"username": "fox", "password": "short"}, 400, "password_too_short"},
		{"long password", map[string]string{"username": "fox", "password": strings.Repeat("a", 300)}, 400, "password_too_long"},
		{"long display name", map[string]string{"username": "fox", "password": goodPassword, "display_name": strings.Repeat("я", 101)}, 400, "invalid_display_name"},
		{"control in display name", map[string]string{"username": "fox", "password": goodPassword, "display_name": "a\nb"}, 400, "invalid_display_name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, body, _ := env.Register(c.fields)
			wantError(t, status, body, c.status, c.code)
		})
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 {
		t.Errorf("%d users after refusals", n)
	}

	status, body, _ := env.Post("/api/auth/register", `{"username":"fox","bogus":1}`)
	wantError(t, status, body, http.StatusBadRequest, "bad_request")
}

func TestRegisterStoresCleanedValues(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.Registration = foxauth.Open; c.Mailer = nil })
	status, body, _ := env.Register(map[string]string{
		"username": " Fox ", "email": "Fox@Example.COM", "password": goodPassword, "display_name": "  Mr Fox  ",
	})
	if status != http.StatusCreated {
		t.Fatalf("answered %d %s", status, body)
	}
	u, err := env.Store.UserByUsername(t.Context(), "fox")
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "fox@example.com" || u.EmailConfirmed || u.DisplayName != "Mr Fox" || !u.HasPassword {
		t.Errorf("user = %+v", u)
	}
	// The password works for signing in.
	env.Client.Jar.SetCookies(mustURL(t, env.Server.URL), nil)
	if status, _, _ := env.PostLogin("fox", goodPassword); status != http.StatusOK {
		t.Errorf("sign-in with the new password: %d", status)
	}
}

func TestRegisterByEmail(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { inviteByEmail(c); c.Mailer = nil })
	_, token := env.newInvite(foxauth.NewInvite{})

	status, body, _ := env.Register(map[string]string{"token": token, "username": "fox", "email": "a@example.com", "password": goodPassword})
	wantError(t, status, body, http.StatusBadRequest, "bad_request")
	status, body, _ = env.Register(map[string]string{"token": token, "password": goodPassword})
	wantError(t, status, body, http.StatusBadRequest, "invalid_email")

	status, body, _ = env.Register(map[string]string{"token": token, "email": "A@Example.com", "password": goodPassword})
	if status != http.StatusCreated {
		t.Fatalf("answered %d %s", status, body)
	}
	if u, err := env.Store.UserByEmail(t.Context(), "a@example.com"); err != nil || u.Username != "" {
		t.Errorf("user = %+v, %v", u, err)
	}
}

func TestInviteCheckDoesNotUseIt(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	_, token := env.newInvite(foxauth.NewInvite{})
	for range 3 {
		status, body, _ := env.Post("/api/auth/invite/check", fmt.Sprintf(`{"token":%q}`, token))
		if status != http.StatusOK {
			t.Fatalf("check answered %d %s", status, body)
		}
	}
	status, body, _ := env.Post("/api/auth/invite/check", `{"token":"nonsense"}`)
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	if status, body, _ := env.Register(reg(token, "fox")); status != http.StatusCreated {
		t.Fatalf("registration after checks: %d %s", status, body)
	}
	status, body, _ = env.Post("/api/auth/invite/check", fmt.Sprintf(`{"token":%q}`, token))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
}

func TestInviteCheckInClosedMode(t *testing.T) {
	env := newTestAuth(t, nil)
	_, token := env.newInvite(foxauth.NewInvite{})
	status, body, _ := env.Post("/api/auth/invite/check", fmt.Sprintf(`{"token":%q}`, token))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	link, _ := env.Auth.SetupLink(t.Context())
	if status, _, _ := env.Post("/api/auth/invite/check", fmt.Sprintf(`{"token":%q}`, tokenOf(t, link))); status != http.StatusOK {
		t.Errorf("setup link: %d", status)
	}
}

func TestInviteIsSingleUse(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	_, token := env.newInvite(foxauth.NewInvite{})
	if status, body, _ := env.Register(reg(token, "one")); status != http.StatusCreated {
		t.Fatalf("first: %d %s", status, body)
	}
	status, body, _ := env.Register(reg(token, "two"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	if _, err := env.Store.UserByUsername(t.Context(), "two"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("second account exists: %v", err)
	}
}

func TestInviteExpires(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	_, token := env.newInvite(foxauth.NewInvite{})
	env.Clock.Advance(7*24*time.Hour - time.Second)
	// Still good on day 7; the check must not spend it either.
	if status, _, _ := env.Post("/api/auth/invite/check", fmt.Sprintf(`{"token":%q}`, token)); status != http.StatusOK {
		t.Fatalf("check just before the end: %d", status)
	}
	env.Clock.Advance(24*time.Hour + time.Second) // day 8
	status, body, _ := env.Register(reg(token, "late"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
}

func TestInviteRevoked(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	inv, token := env.newInvite(foxauth.NewInvite{})
	if err := env.Store.RevokeInvite(t.Context(), inv.ID); err != nil {
		t.Fatal(err)
	}
	status, body, _ := env.Register(reg(token, "fox"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
}

func TestInviteRace(t *testing.T) {
	for name, dsn := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			env := newTestAuthWith(t, withMode(foxauth.InviteOnly), sqlite.Options{}, dsn)
			_, token := env.newInvite(foxauth.NewInvite{})
			const workers = 8
			statuses := make([]int, workers)
			var wg sync.WaitGroup
			for i := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					b, _ := json.Marshal(reg(token, fmt.Sprintf("racer%d", i)))
					// Each racer is its own browser: a shared jar would make them replace each other's session.
					statuses[i] = postWithoutJar(t, env, "/api/auth/register", string(b))
				}()
			}
			wg.Wait()
			created := 0
			for _, s := range statuses {
				switch s {
				case http.StatusCreated:
					created++
				case http.StatusNotFound: // invite_invalid
				default:
					t.Errorf("a racer got %d, want 201 or 404", s)
				}
			}
			if created != 1 || env.QueryInt(`SELECT COUNT(*) FROM auth_users`) != 1 {
				t.Errorf("%d answers 201, %d accounts, want exactly 1 of each", created, env.QueryInt(`SELECT COUNT(*) FROM auth_users`))
			}
		})
	}
}

func postWithoutJar(t *testing.T, env *testEnv, path, body string) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, env.Server.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestTakenUsernameKeepsInvite(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	env.AddUser("fox", foxauth.RoleUser)
	_, token := env.newInvite(foxauth.NewInvite{})
	status, body, _ := env.Register(reg(token, "fox"))
	wantError(t, status, body, http.StatusConflict, "username_taken")

	status, body, _ = env.Register(map[string]string{"token": token, "username": "other", "email": "a@example.com", "password": goodPassword})
	if status != http.StatusCreated {
		t.Fatalf("the invite should still work: %d %s", status, body)
	}
}

func TestTakenEmail(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.Registration = foxauth.Open; c.Mailer = nil })
	env.addUserWithHash("fox", "a@example.com", goodHash())
	status, body, _ := env.Register(map[string]string{"username": "other", "email": "A@example.com", "password": goodPassword})
	wantError(t, status, body, http.StatusConflict, "email_taken")
}

func TestOnRegisterFailureRollsBack(t *testing.T) {
	opts := sqlite.Options{OnRegister: func(context.Context, *sql.Tx, foxauth.User, json.RawMessage) error {
		return errors.New("service refused")
	}}
	env := newTestAuthWith(t, withMode(foxauth.InviteOnly), opts, "&_txlock=immediate")
	_, token := env.newInvite(foxauth.NewInvite{})
	status, body, _ := env.Register(reg(token, "fox"))
	wantError(t, status, body, http.StatusInternalServerError, "internal")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 {
		t.Errorf("%d users, want none", n)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != 0 {
		t.Errorf("the invite was spent")
	}
}

func TestOnRegisterGetsData(t *testing.T) {
	type call struct {
		user foxauth.User
		data json.RawMessage
		sees bool // the user row is visible inside the transaction
	}
	var calls []call
	opts := sqlite.Options{OnRegister: func(ctx context.Context, tx *sql.Tx, u foxauth.User, data json.RawMessage) error {
		var n int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_users WHERE id = ?`, u.ID).Scan(&n)
		calls = append(calls, call{u, data, n == 1})
		return err
	}}
	env := newTestAuthWith(t, withMode(foxauth.Open), opts, "&_txlock=immediate")

	_, token := env.newInvite(foxauth.NewInvite{Data: json.RawMessage(`{"team":"red"}`)})
	if status, body, _ := env.Register(reg(token, "one")); status != http.StatusCreated {
		t.Fatalf("with data: %d %s", status, body)
	}
	if status, body, _ := env.Register(reg("", "two")); status != http.StatusCreated {
		t.Fatalf("without invite: %d %s", status, body)
	}
	if len(calls) != 2 {
		t.Fatalf("OnRegister ran %d times", len(calls))
	}
	if string(calls[0].data) != `{"team":"red"}` || calls[0].user.Username != "one" || !calls[0].sees {
		t.Errorf("first call = %+v", calls[0])
	}
	if calls[1].data != nil || !calls[1].sees {
		t.Errorf("second call = %+v, want no data", calls[1])
	}
}

func TestSetupLink(t *testing.T) {
	env := newTestAuth(t, nil)
	first, err := env.Auth.SetupLink(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first, "http://localhost/setup#token=") {
		t.Errorf("link = %q", first)
	}
	// A new link kills the previous one; in Closed mode a dead token looks like any unknown one.
	second, _ := env.Auth.SetupLink(t.Context())
	status, body, _ := env.Register(reg(tokenOf(t, first), "root"))
	wantError(t, status, body, http.StatusForbidden, "registration_closed")

	status, body, _ = env.Register(reg(tokenOf(t, second), "root"))
	if status != http.StatusCreated || !strings.Contains(body, `"role":"admin"`) {
		t.Fatalf("answered %d %s", status, body)
	}
	if again, err := env.Auth.SetupLink(t.Context()); err != nil || again != "" {
		t.Errorf("after the admin exists: %q, %v", again, err)
	}
}

func TestSetupLinkDiesWhenAnAdminAppears(t *testing.T) {
	env := newTestAuth(t, nil)
	link, _ := env.Auth.SetupLink(t.Context())
	env.addAdmin(foxauth.NewUser{User: foxauth.User{Username: "boss"}, PasswordHash: goodHash()})
	status, body, _ := env.Register(reg(tokenOf(t, link), "root"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 1 {
		t.Errorf("%d users", n)
	}
}

func TestSetupLinkUsesItsOwnPathAndIsHidden(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.Links.Setup = "/first-run"; c.Links.Invite = "/join" })
	link, _ := env.Auth.SetupLink(t.Context())
	if !strings.HasPrefix(link, "http://localhost/first-run#token=") {
		t.Errorf("setup link = %q", link)
	}
	if _, l, _ := env.Auth.CreateInvite(t.Context(), foxauth.User{}, foxauth.NewInvite{}); !strings.HasPrefix(l, "http://localhost/join#token=") {
		t.Errorf("invite link = %q", l)
	}
	invites, err := env.Store.Invites(t.Context())
	if err != nil || len(invites) != 1 {
		t.Errorf("the list has %d invites (%v), want only the real one", len(invites), err)
	}
}

func TestSetupLinkIsSetByColumnNotNote(t *testing.T) {
	// An invite whose note says "setup" is an ordinary invite: Closed mode still refuses it.
	env := newTestAuth(t, nil)
	_, token := env.newInvite(foxauth.NewInvite{Note: "setup", Role: foxauth.RoleAdmin})
	status, body, _ := env.Register(reg(token, "root"))
	wantError(t, status, body, http.StatusForbidden, "registration_closed")
}

func TestRegisteringWhileSignedInReplacesTheSession(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	old := env.AddUser("old", foxauth.RoleUser)
	env.Login(old)
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 1 {
		t.Fatalf("%d sessions before", n)
	}
	if status, body, _ := env.Register(reg("", "fresh")); status != http.StatusCreated {
		t.Fatalf("answered %d %s", status, body)
	}
	if status, body := env.Get("/whoami"); status != 200 || body != "fresh" {
		t.Errorf("whoami: %d %q", status, body)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?`, old); n != 0 {
		t.Errorf("the old session is still there")
	}
}

func TestRegisterLimitPerAddress(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	// Wrong tokens are guesses: they count, on both routes together.
	for i := range 30 {
		path, body := "/api/auth/register", `{"token":"guess","username":"fox","password":"correct horse battery"}`
		if i%2 == 1 {
			path, body = "/api/auth/invite/check", `{"token":"guess"}`
		}
		if status, answer, _ := env.Post(path, body); status != http.StatusNotFound {
			t.Fatalf("attempt %d: %d %s", i, status, answer)
		}
	}
	status, body, header := env.Post("/api/auth/invite/check", `{"token":"guess"}`)
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	env.Clock.Advance(15 * time.Minute)
	if status, _, _ := env.Post("/api/auth/invite/check", `{"token":"guess"}`); status != http.StatusNotFound {
		t.Errorf("after the window: %d", status)
	}
}

func TestInvitedRegistrationsDoNotEatTheAllowance(t *testing.T) {
	for _, mode := range []foxauth.Registration{foxauth.InviteOnly, foxauth.Open} {
		t.Run(string(mode), func(t *testing.T) {
			env := newTestAuth(t, withMode(mode))
			for i := range 32 { // more than the limit: an office behind one address
				_, token := env.newInvite(foxauth.NewInvite{})
				if status, body, _ := env.Register(reg(token, fmt.Sprintf("user%02d", i))); status != http.StatusCreated {
					t.Fatalf("registration %d: %d %s", i, status, body)
				}
			}
		})
	}
}

// Without an invite nothing else would stop one visitor from making accounts without end.
func TestOpenRegistrationsCountAgainstTheAddress(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	for i := range 30 {
		if status, body, _ := env.Register(reg("", fmt.Sprintf("user%02d", i))); status != http.StatusCreated {
			t.Fatalf("registration %d: %d %s", i, status, body)
		}
	}
	status, body, _ := env.Register(reg("", "onemore"))
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	env.Clock.Advance(15 * time.Minute)
	if status, body, _ := env.Register(reg("", "onemore")); status != http.StatusCreated {
		t.Fatalf("after the window: %d %s", status, body)
	}
}

func TestGoodChecksDoNotEatTheAllowance(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	_, token := env.newInvite(foxauth.NewInvite{})
	for i := range 35 {
		if status, body, _ := env.Post("/api/auth/invite/check", fmt.Sprintf(`{"token":%q}`, token)); status != http.StatusOK {
			t.Fatalf("check %d: %d %s", i, status, body)
		}
	}
	if status, body, _ := env.Register(reg(token, "fox")); status != http.StatusCreated {
		t.Fatalf("registration after many checks: %d %s", status, body)
	}
}

func TestBadChecksStillRunIntoTheLimit(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	for range 30 {
		env.Post("/api/auth/invite/check", `{"token":"guess"}`)
	}
	status, body, _ := env.Post("/api/auth/invite/check", `{"token":"guess"}`)
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
}

// A hook's error is the service's, whatever it wraps: it must never pass for the store's own answer.
func TestOnRegisterErrorsAreAlwaysInternal(t *testing.T) {
	for name, cause := range map[string]error{
		"not found":      foxauth.ErrNotFound,
		"username taken": foxauth.ErrUsernameTaken,
		"email taken":    foxauth.ErrEmailTaken,
		"used":           foxauth.ErrUsed,
	} {
		t.Run(name, func(t *testing.T) {
			var logs syncBuilder
			opts := sqlite.Options{OnRegister: func(context.Context, *sql.Tx, foxauth.User, json.RawMessage) error {
				return fmt.Errorf("hook says: %w", cause)
			}}
			env := newTestAuthWith(t, func(c *foxauth.Config) {
				c.Registration = foxauth.Open
				c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			}, opts, "&_txlock=immediate")
			status, body, _ := env.Register(reg("", "fox"))
			wantError(t, status, body, http.StatusInternalServerError, "internal")
			if !strings.Contains(logs.String(), "hook says") {
				t.Errorf("the cause was not logged: %q", logs.String())
			}
		})
	}
}

func TestRegisterFaultGivesTheAttemptBack(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	env.DB.Exec(`DROP TABLE auth_sessions`) // the new session cannot be made
	for i := range 32 {
		if status, _, _ := env.Register(reg("", fmt.Sprintf("user%02d", i))); status != http.StatusInternalServerError {
			t.Fatalf("attempt %d answered %d, want 500", i, status)
		}
	}
}

func TestRegisterKeepsTheOldSessionWhenTheNewOneFails(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	env.Login(env.AddUser("old", foxauth.RoleUser))
	env.DB.Exec(`CREATE TRIGGER no_more BEFORE INSERT ON auth_sessions BEGIN SELECT RAISE(ABORT, 'full'); END`)
	if status, _, _ := env.Register(reg("", "fresh")); status != http.StatusInternalServerError {
		t.Fatalf("answered %d, want 500", status)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_sessions`); n != 1 {
		t.Fatalf("%d sessions, the old one should stay", n)
	}
}

func TestPasswordIsHashedOnlyForAValidInvite(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	var hashes atomic.Int32
	env.Auth.SetHash(func(p string) (string, error) {
		hashes.Add(1)
		return foxauth.CheapHash(p)
	})
	if status, _, _ := env.Register(reg("nonsense", "fox")); status != http.StatusNotFound {
		t.Fatalf("answered %d", status)
	}
	if n := hashes.Load(); n != 0 {
		t.Fatalf("hashed %d times for an unknown invite", n)
	}
	_, token := env.newInvite(foxauth.NewInvite{})
	if status, _, _ := env.Register(reg(token, "fox")); status != http.StatusCreated {
		t.Fatalf("answered %d", status)
	}
	if n := hashes.Load(); n != 1 {
		t.Errorf("hashed %d times for a valid one", n)
	}
}

// Registration and sign-in have separate allowances, in both directions.
func TestRegisterAndLoginLimitsAreSeparate(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	env.AddPasswordUser("otto", "")
	for range 30 {
		env.PostLogin("nobody", "wrong password")
	}
	if status, _, _ := env.PostLogin("nobody", "wrong password"); status != http.StatusTooManyRequests {
		t.Fatalf("login not limited: %d", status)
	}
	if status, body, _ := env.Register(reg("", "fox")); status != http.StatusCreated {
		t.Fatalf("registration after exhausted logins: %d %s", status, body)
	}

	env2 := newTestAuth(t, withMode(foxauth.InviteOnly))
	env2.AddPasswordUser("otto", "")
	for range 30 {
		env2.Register(reg("guess", "fox"))
	}
	if status, _, _ := env2.PostLogin("otto", goodPassword); status != http.StatusOK {
		t.Fatalf("login after exhausted registrations: %d", status)
	}
}
