package foxauth_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

const confirmEmailBody = `{"status":"confirm_email"}` + "\n"

// openByEmail is the mode in which anybody may register with an address they can confirm.
func openByEmail(c *foxauth.Config) {
	c.Registration, c.Identifier = foxauth.Open, foxauth.ByEmail
}

func inviteByEmail(c *foxauth.Config) {
	c.Registration, c.Identifier = foxauth.InviteOnly, foxauth.ByEmail
}

func byEmail(c *foxauth.Config) { c.Identifier = foxauth.ByEmail }

// addEmailUser stores a user whose address is confirmed or not and whose password is goodPassword.
func (e *testEnv) addEmailUser(username, email string, confirmed bool) string {
	e.t.Helper()
	id := foxauth.NewID()
	_, err := e.Store.CreateUser(e.t.Context(), foxauth.NewUser{
		User: foxauth.User{ID: id, Username: username, Email: email, EmailConfirmed: confirmed,
			Role: foxauth.RoleUser, CreatedAt: e.Clock.Now()},
		PasswordHash: goodHash(),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *testEnv) postJSON(path string, fields map[string]string) (int, string, http.Header) {
	e.t.Helper()
	b, _ := json.Marshal(fields)
	return e.Post(path, string(b))
}

func (e *testEnv) forgot(email string) (int, string, http.Header) {
	e.t.Helper()
	return e.postJSON("/api/auth/password/forgot", map[string]string{"email": email})
}

func (e *testEnv) changeEmail(email, password string) (int, string, http.Header) {
	e.t.Helper()
	return e.postJSON("/api/auth/email", map[string]string{"email": email, "password": password})
}

func (e *testEnv) confirm(token string) (int, string, http.Header) {
	e.t.Helper()
	return e.postJSON("/api/auth/email/confirm", map[string]string{"token": token})
}

// registerByEmail registers without an invite and checks the one answer that always gets.
func (e *testEnv) registerByEmail(email string) {
	e.t.Helper()
	e.registerPending("", email, goodPassword)
}

// registerPending registers where an address has to be confirmed first. token may be empty.
func (e *testEnv) registerPending(token, email, password string) {
	e.t.Helper()
	status, body, hdr := e.Register(map[string]string{"token": token, "email": email, "password": password})
	if status != http.StatusAccepted || body != confirmEmailBody {
		e.t.Fatalf("registration answered %d %s", status, body)
	}
	if len(hdr.Values("Set-Cookie")) != 0 {
		e.t.Fatal("a registration that waits signed the person in")
	}
}

func (e *testEnv) wantConfirm(token, want string) {
	e.t.Helper()
	status, body, hdr := e.confirm(token)
	if status != http.StatusOK || body != fmt.Sprintf("{\"status\":%q}\n", want) {
		e.t.Fatalf("confirmation answered %d %s, want %q", status, body, want)
	}
	if len(hdr.Values("Set-Cookie")) != 0 {
		e.t.Fatal("a confirmation must not sign the person in")
	}
}

func (e *testEnv) wantEmail(userID, email string, confirmed bool) {
	e.t.Helper()
	u, err := e.Store.UserByID(e.t.Context(), userID)
	if err != nil {
		e.t.Fatal(err)
	}
	if u.Email != email || u.EmailConfirmed != confirmed {
		e.t.Fatalf("address = %q (confirmed %v), want %q (%v)", u.Email, u.EmailConfirmed, email, confirmed)
	}
}

var linkPattern = regexp.MustCompile(`http://localhost/\S+`)

func linkIn(t *testing.T, m foxauth.Message) string {
	t.Helper()
	link := linkPattern.FindString(m.Text)
	if link == "" {
		t.Fatalf("no link in %q", m.Text)
	}
	return link
}

// tokenIn takes the token out of a letter whose link leads to path.
func tokenIn(t *testing.T, m foxauth.Message, path string) string {
	t.Helper()
	link := linkIn(t, m)
	if !strings.HasPrefix(link, "http://localhost"+path+"#") {
		t.Fatalf("the letter links to %q, want %s", link, path)
	}
	return tokenOf(t, link)
}

func TestForgot(t *testing.T) {
	env := newTestAuth(t, nil)
	env.addEmailUser("fox", "fox@example.com", true)
	env.addEmailUser("cat", "cat@example.com", false)
	_, err := env.Store.CreateUser(t.Context(), foxauth.NewUser{User: foxauth.User{
		ID: "oidc", Username: "oidc", Email: "oidc@example.com", EmailConfirmed: true, Role: foxauth.RoleUser, CreatedAt: env.Clock.Now(),
	}})
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, email string
		letters     int
	}{
		{"confirmed address with a password", " Fox@Example.com ", 1},
		{"unconfirmed address", "cat@example.com", 0},
		{"account without a password", "oidc@example.com", 0},
		{"unknown address", "nobody@example.com", 0},
		{"not an address", "nope", 0},
		{"empty", "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, body, _ := env.forgot(c.email)
			if status != http.StatusAccepted || body != "{}\n" {
				t.Errorf("answered %d %q", status, body)
			}
			sent := env.Letters()
			if len(sent) != c.letters {
				t.Fatalf("%d letters, want %d", len(sent), c.letters)
			}
			if c.letters == 0 {
				return
			}
			if sent[0].To != "fox@example.com" {
				t.Errorf("To = %q", sent[0].To)
			}
			token := tokenIn(t, sent[0], "/reset")
			if status, body, _ := env.resetPassword(token, newPassword); status != http.StatusNoContent {
				t.Fatalf("the link in the letter: %d %s", status, body)
			}
			if status, _, _ := env.PostLogin("fox", newPassword); status != http.StatusOK {
				t.Errorf("sign-in with the new password: %d", status)
			}
		})
	}
}

func TestForgotWithoutMailer(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.Mailer = nil })
	env.addEmailUser("fox", "fox@example.com", true)
	if status, body, _ := env.forgot("fox@example.com"); status != http.StatusAccepted || body != "{}\n" {
		t.Errorf("answered %d %q", status, body)
	}
	env.Auth.Wait()
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 0 {
		t.Errorf("%d tokens nobody will ever get", n)
	}
}

func TestForgotIsLimitedPerAddress(t *testing.T) {
	env := newTestAuth(t, nil)
	for i := range 30 {
		if status, body, _ := env.forgot(fmt.Sprintf("user%d@example.com", i)); status != http.StatusAccepted {
			t.Fatalf("request %d: %d %s", i, status, body)
		}
	}
	status, body, hdr := env.forgot("one.more@example.com")
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
}

// A slow mail server must neither hold up the answer nor, by doing so, show that there is an
// account. The letter goes on after the request is over, with a time limit of its own.
func TestLetterIsSentAfterTheAnswer(t *testing.T) {
	env := newTestAuth(t, nil)
	env.addEmailUser("fox", "fox@example.com", true)
	answered := make(chan struct{})
	var left time.Duration
	env.Mailer.onSend = func(ctx context.Context, _ foxauth.Message) error {
		<-answered // would deadlock if the answer waited for the letter
		deadline, ok := ctx.Deadline()
		if !ok {
			return errors.New("no time limit")
		}
		left = time.Until(deadline)
		return ctx.Err() // the request's context is cancelled by now
	}
	if status, _, _ := env.forgot("fox@example.com"); status != http.StatusAccepted {
		t.Fatalf("answered %d", status)
	}
	close(answered)
	env.Letter("fox@example.com")
	if left <= 0 || left > 30*time.Second {
		t.Errorf("%v left to send the letter, want at most 30 s", left)
	}
}

// Three letters an hour go to one address, and the answers do not show when that is over.
// Reset letters have a budget of their own: registering with somebody's address must not keep
// them from getting back into their account.
func TestLettersPerAddressAreLimited(t *testing.T) {
	env := newTestAuth(t, openByEmail)
	env.addEmailUser("", "fox@example.com", true)
	env.addEmailUser("", "other@example.com", true)
	for range 3 {
		env.registerByEmail("fox@example.com")
		env.Letter("fox@example.com")
	}
	env.registerByEmail("fox@example.com")
	env.wantNoLetters()

	var last string
	for range 3 {
		env.forgot("fox@example.com")
		last = tokenIn(t, env.Letter("fox@example.com"), "/reset")
	}
	if status, body, _ := env.forgot("fox@example.com"); status != http.StatusAccepted || body != "{}\n" {
		t.Errorf("over the limit: %d %q", status, body)
	}
	env.wantNoLetters()
	env.forgot("other@example.com") // somebody else's letters are not affected
	env.Letter("other@example.com")

	// A request that sends nothing must not kill the link sent before it.
	if status, body, _ := env.resetPassword(last, newPassword); status != http.StatusNoContent {
		t.Fatalf("the last letter's link: %d %s", status, body)
	}
	env.Clock.Advance(time.Hour)
	env.forgot("fox@example.com")
	env.Letter("fox@example.com")
	env.registerByEmail("fox@example.com")
	env.Letter("fox@example.com")
}

// Every request counts, also one that sends nothing: a count that depended on it would show who
// has an account.
func TestRequestsWithoutALetterCountToo(t *testing.T) {
	env := newTestAuth(t, nil)
	for range 3 {
		env.forgot("fox@example.com")
	}
	env.wantNoLetters()
	env.addEmailUser("fox", "fox@example.com", true)
	env.forgot("fox@example.com")
	env.wantNoLetters()
}

// The same for a change to an address somebody else has confirmed. The count shows once they leave.
func TestRequestsForATakenAddressCount(t *testing.T) {
	env := newTestAuth(t, nil)
	env.addEmailUser("me", "", false)
	victim := env.addEmailUser("victim", "victim@example.com", true)
	env.SignIn("me")
	for range 3 {
		env.changeEmail("victim@example.com", goodPassword)
	}
	if err := env.Store.DeleteUser(t.Context(), victim); err != nil {
		t.Fatal(err)
	}
	env.changeEmail("victim@example.com", goodPassword)
	env.wantNoLetters()
}

func TestOpenEmailRegistration(t *testing.T) {
	var registered []foxauth.User
	opts := sqlite.Options{OnRegister: func(_ context.Context, _ *sql.Tx, u foxauth.User, _ json.RawMessage) error {
		registered = append(registered, u)
		return nil
	}}
	env := newTestAuthWith(t, openByEmail, opts, "&_txlock=immediate")
	status, body, hdr := env.Register(map[string]string{
		"email": "Fox@Example.com", "password": goodPassword, "display_name": " Mr Fox ",
	})
	if status != http.StatusAccepted || body != confirmEmailBody || len(hdr.Values("Set-Cookie")) != 0 {
		t.Fatalf("answered %d %s %v", status, body, hdr)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 || len(registered) != 0 {
		t.Fatalf("%d accounts and %d OnRegister calls before the address is confirmed", n, len(registered))
	}
	status, body, _ = env.PostLogin("fox@example.com", goodPassword)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")
	env.wantMe(http.StatusUnauthorized)

	token := tokenIn(t, env.Letter("fox@example.com"), "/confirm")
	env.wantConfirm(token, "registered")
	env.wantMe(http.StatusUnauthorized)
	if len(registered) != 1 {
		t.Fatalf("OnRegister ran %d times", len(registered))
	}
	u, err := env.Store.UserByEmail(t.Context(), "fox@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !u.EmailConfirmed || u.DisplayName != "Mr Fox" || u.Role != foxauth.RoleUser || !u.HasPassword || u.ID != registered[0].ID {
		t.Errorf("user = %+v", u)
	}
	if status, body, _ := env.PostLogin("fox@example.com", goodPassword); status != http.StatusOK {
		t.Fatalf("sign-in after confirming: %d %s", status, body)
	}
	status, body, _ = env.confirm(token)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

func TestOpenEmailRegistrationChecksInput(t *testing.T) {
	env := newTestAuth(t, openByEmail)
	for code, fields := range map[string]map[string]string{
		"bad_request":        {"username": "fox", "email": "fox@example.com", "password": goodPassword},
		"invalid_email":      {"email": "nope", "password": goodPassword},
		"password_too_short": {"email": "fox@example.com", "password": "short"},
	} {
		status, body, _ := env.Register(fields)
		wantError(t, status, body, http.StatusBadRequest, code)
	}
	env.wantNoLetters()
}

// Whether an address has an account is told only to its owner, by letter. The visitor gets the
// same answer after the same work.
func TestOpenEmailRegistrationOfATakenAddress(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { openByEmail(c); c.Links.Login = "/sign-in" })
	id := env.addEmailUser("", "fox@example.com", true)
	var hashes atomic.Int32
	env.Auth.SetHash(func(p string) (string, error) {
		hashes.Add(1)
		return foxauth.CheapHash(p)
	})

	env.registerByEmail("fox@example.com")
	if n := hashes.Load(); n != 1 {
		t.Errorf("%d hashes for a taken address, want 1 as for a free one", n)
	}
	m := env.Letter("fox@example.com")
	if link := linkIn(t, m); link != "http://localhost/sign-in" {
		t.Errorf("the letter links to %q", link)
	}
	if !strings.Contains(m.Text, "already") {
		t.Errorf("the letter does not say that the account exists: %q", m.Text)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 1 {
		t.Errorf("%d accounts", n)
	}
	env.wantEmail(id, "fox@example.com", true)
}

// Somebody else starting a registration with an address does not keep its owner out, whether
// their letter is still valid or not.
func TestUnconfirmedDoesNotBlockOwner(t *testing.T) {
	env := newTestAuth(t, openByEmail)
	register := func(password string) string {
		t.Helper()
		status, body, _ := env.Register(map[string]string{"email": "fox@example.com", "password": password})
		if status != http.StatusAccepted || body != confirmEmailBody {
			t.Fatalf("answered %d %s", status, body)
		}
		return tokenIn(t, env.Letter("fox@example.com"), "/confirm")
	}
	stranger := register("password of a stranger")
	owner := register(goodPassword)
	expired := register("a forgotten registration")

	env.wantConfirm(owner, "registered")
	status, body, _ := env.confirm(stranger)
	wantError(t, status, body, http.StatusConflict, "email_taken")
	if status, body, _ := env.PostLogin("fox@example.com", goodPassword); status != http.StatusOK {
		t.Fatalf("the owner's password: %d %s", status, body)
	}
	env.Clock.Advance(24 * time.Hour)
	status, body, _ = env.confirm(expired)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

// An invite or a setup link permits a registration, but the address still has to be confirmed
// before there is an account. The invite waits with it and is used only then.
func TestInvitedRegistrationWaitsForTheAddress(t *testing.T) {
	var data []string
	opts := sqlite.Options{OnRegister: func(_ context.Context, _ *sql.Tx, _ foxauth.User, inviteData json.RawMessage) error {
		data = append(data, string(inviteData))
		return nil
	}}
	env := newTestAuthWith(t, inviteByEmail, opts, "&_txlock=immediate")
	inv, invite := env.newInvite(foxauth.NewInvite{Role: foxauth.RoleAdmin, Data: json.RawMessage(`{"team":"red"}`)})

	env.registerPending(invite, "fox@example.com", goodPassword)
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 || len(data) != 0 {
		t.Fatalf("%d accounts and %d OnRegister calls before the address is confirmed", n, len(data))
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != 0 {
		t.Fatal("the invite is used before the address is confirmed")
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens WHERE instr(data, ?) > 0`, invite); n != 0 {
		t.Error("the invite's secret is stored")
	}
	status, body, _ := env.PostLogin("fox@example.com", goodPassword)
	wantError(t, status, body, http.StatusUnauthorized, "invalid_credentials")

	token := tokenIn(t, env.Letter("fox@example.com"), "/confirm")
	env.wantConfirm(token, "registered")
	status, body, _ = env.PostLogin("fox@example.com", goodPassword)
	if status != http.StatusOK || !strings.Contains(body, `"role":"admin"`) || !strings.Contains(body, `"email_confirmed":true`) {
		t.Fatalf("sign-in: %d %s", status, body)
	}
	if !slices.Equal(data, []string{`{"team":"red"}`}) {
		t.Errorf("OnRegister got %q", data)
	}
	u, err := env.Store.UserByEmail(t.Context(), "fox@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE id = ? AND used_by = ? AND used_at <> 0`, inv.ID, u.ID); n != 1 {
		t.Error("the invite does not say who used it")
	}
	status, body, _ = env.confirm(token)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

func TestInvitedRegistrationIsCheckedAtOnce(t *testing.T) {
	env := newTestAuth(t, inviteByEmail)
	_, invite := env.newInvite(foxauth.NewInvite{})
	for _, c := range []struct {
		token, email string
		status       int
		code         string
	}{
		{"", "fox@example.com", http.StatusForbidden, "invite_required"},
		{"nonsense", "fox@example.com", http.StatusNotFound, "invite_invalid"},
		{invite, "nope", http.StatusBadRequest, "invalid_email"},
	} {
		status, body, _ := env.Register(map[string]string{"token": c.token, "email": c.email, "password": goodPassword})
		wantError(t, status, body, c.status, c.code)
	}
	env.wantNoLetters()
}

func TestTwoPendingRegistrationsOnOneInvite(t *testing.T) {
	env := newTestAuth(t, inviteByEmail)
	_, invite := env.newInvite(foxauth.NewInvite{})
	env.registerPending(invite, "one@example.com", goodPassword)
	one := tokenIn(t, env.Letter("one@example.com"), "/confirm")
	env.registerPending(invite, "two@example.com", goodPassword)
	two := tokenIn(t, env.Letter("two@example.com"), "/confirm")

	env.wantConfirm(two, "registered")
	status, body, _ := env.confirm(one)
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 1 {
		t.Errorf("%d accounts, want 1", n)
	}
}

func TestPendingRegistrationsRaceForOneInvite(t *testing.T) {
	for name, dsn := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			env := newTestAuthWith(t, inviteByEmail, sqlite.Options{}, dsn)
			_, invite := env.newInvite(foxauth.NewInvite{})
			const racers = 8
			tokens := make([]string, racers)
			for i := range tokens {
				email := fmt.Sprintf("racer%d@example.com", i)
				env.registerPending(invite, email, goodPassword)
				tokens[i] = tokenIn(t, env.Letter(email), "/confirm")
			}
			statuses := make([]int, racers)
			var wg sync.WaitGroup
			for i, token := range tokens {
				wg.Go(func() {
					statuses[i] = postWithoutJar(t, env, "/api/auth/email/confirm", fmt.Sprintf(`{"token":%q}`, token))
				})
			}
			wg.Wait()
			slices.Sort(statuses)
			if statuses[0] != http.StatusOK || statuses[1] != http.StatusNotFound || statuses[racers-1] != http.StatusNotFound {
				t.Errorf("answers %v, want one 200 and the rest 404", statuses)
			}
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 1 {
				t.Errorf("%d accounts, want 1", n)
			}
		})
	}
}

func TestInviteGoneBeforeConfirming(t *testing.T) {
	for name, lose := range map[string]func(*testEnv, foxauth.Invite){
		"revoked": func(env *testEnv, inv foxauth.Invite) {
			if err := env.Store.RevokeInvite(t.Context(), inv.ID); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(env *testEnv, _ foxauth.Invite) { env.Clock.Advance(time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestAuth(t, inviteByEmail)
			inv, invite := env.newInvite(foxauth.NewInvite{})
			env.Clock.Advance(7*24*time.Hour - time.Hour) // the invite has an hour left, the letter a day
			env.registerPending(invite, "fox@example.com", goodPassword)
			token := tokenIn(t, env.Letter("fox@example.com"), "/confirm")
			lose(env, inv)
			status, body, _ := env.confirm(token)
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 {
				t.Errorf("%d accounts", n)
			}
		})
	}
}

// The invite is revoked after the confirmation has looked at it and before it is used.
func TestInviteGoneWhileConfirming(t *testing.T) {
	env := newTestAuth(t, inviteByEmail)
	inv, invite := env.newInvite(foxauth.NewInvite{})
	env.registerPending(invite, "fox@example.com", goodPassword)
	env.Store.beforeRegister = func() {
		if err := env.Store.RevokeInvite(t.Context(), inv.ID); err != nil {
			t.Error(err)
		}
	}
	status, body, _ := env.confirm(tokenIn(t, env.Letter("fox@example.com"), "/confirm"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
}

func TestSetupLinkByEmail(t *testing.T) {
	for _, mode := range []foxauth.Registration{foxauth.Open, foxauth.InviteOnly, foxauth.Closed} {
		t.Run(string(mode), func(t *testing.T) {
			pending := func() (*testEnv, string) {
				env := newTestAuth(t, func(c *foxauth.Config) { byEmail(c); c.Registration = mode })
				link, err := env.Auth.SetupLink(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				env.registerPending(tokenOf(t, link), "boss@example.com", goodPassword)
				return env, tokenIn(t, env.Letter("boss@example.com"), "/confirm")
			}

			env, token := pending()
			env.wantConfirm(token, "registered")
			status, body, _ := env.PostLogin("boss@example.com", goodPassword)
			if status != http.StatusOK || !strings.Contains(body, `"role":"admin"`) {
				t.Fatalf("sign-in: %d %s", status, body)
			}

			env, token = pending()
			env.addAdmin(foxauth.NewUser{User: foxauth.User{Email: "admin@example.com"}, PasswordHash: goodHash()})
			status, body, _ = env.confirm(token)
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")

			env, token = pending()
			if _, err := env.Auth.SetupLink(t.Context()); err != nil { // replaces the first one
				t.Fatal(err)
			}
			status, body, _ = env.confirm(token)
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")
		})
	}
}

// A stranger registers with the address of somebody whose own invited registration waits. Each
// letter makes only the account of its own registration, and only one of them can.
func TestStrangerAndInvitedOwnerBothPending(t *testing.T) {
	const strangersPassword = "password of a stranger"
	for _, ownerFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("owner first %v", ownerFirst), func(t *testing.T) {
			env := newTestAuth(t, openByEmail)
			_, invite := env.newInvite(foxauth.NewInvite{Role: foxauth.RoleAdmin})
			env.registerPending(invite, "owner@example.com", goodPassword)
			owner := tokenIn(t, env.Letter("owner@example.com"), "/confirm")
			env.registerPending("", "owner@example.com", strangersPassword)
			stranger := tokenIn(t, env.Letter("owner@example.com"), "/confirm")

			first, second := owner, stranger
			right, wrong, role := goodPassword, strangersPassword, "admin"
			if !ownerFirst {
				first, second = stranger, owner
				right, wrong, role = strangersPassword, goodPassword, "user"
			}
			env.wantConfirm(first, "registered")
			status, body, _ := env.confirm(second)
			wantError(t, status, body, http.StatusConflict, "email_taken")

			if status, _, _ := env.PostLogin("owner@example.com", wrong); status != http.StatusUnauthorized {
				t.Errorf("the other registration's password: %d", status)
			}
			status, body, _ = env.PostLogin("owner@example.com", right)
			if status != http.StatusOK || !strings.Contains(body, `"role":"`+role+`"`) {
				t.Errorf("the confirmed registration's password: %d %s", status, body)
			}
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); (n == 1) != ownerFirst {
				t.Errorf("%d invites used", n)
			}
		})
	}
}

func TestInvitedRegistrationOfATakenAddress(t *testing.T) {
	env := newTestAuth(t, inviteByEmail)
	env.addEmailUser("", "fox@example.com", true)
	_, invite := env.newInvite(foxauth.NewInvite{})
	env.registerPending(invite, "fox@example.com", newPassword)
	if link := linkIn(t, env.Letter("fox@example.com")); link != "http://localhost/login" {
		t.Errorf("the letter links to %q", link)
	}
	env.registerPending(invite, "cat@example.com", goodPassword) // the invite is not used up
	env.wantConfirm(tokenIn(t, env.Letter("cat@example.com"), "/confirm"), "registered")
}

// Every registration that waits stays counted, an invited one too: the invite is not spent until
// the address is confirmed, so it alone would let its holder write to any number of strangers.
func TestPendingRegistrationsAndTheAllowance(t *testing.T) {
	for name, newToken := range map[string]func(*testEnv) string{
		"no token": func(*testEnv) string { return "" },
		"invite": func(env *testEnv) string {
			_, token := env.newInvite(foxauth.NewInvite{})
			return token
		},
		"setup link": func(env *testEnv) string {
			link, err := env.Auth.SetupLink(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return tokenOf(t, link)
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestAuth(t, openByEmail)
			token := newToken(env)
			for i := range 30 {
				env.registerPending(token, fmt.Sprintf("user%d@example.com", i), goodPassword)
			}
			status, body, _ := env.Register(map[string]string{"token": token, "email": "more@example.com", "password": goodPassword})
			wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
		})
	}
}

// Without a mailer nothing can be confirmed, so the invite is enough for an account.
func TestInviteEmailRegistration(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) {
		c.Registration, c.Identifier, c.Mailer = foxauth.InviteOnly, foxauth.ByEmail, nil
	})
	_, token := env.newInvite(foxauth.NewInvite{})
	status, body, _ := env.Register(map[string]string{"token": token, "email": "fox@example.com", "password": goodPassword})
	if status != http.StatusCreated {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantMe(http.StatusOK)
	u, err := env.Store.UserByEmail(t.Context(), "fox@example.com")
	if err != nil || u.EmailConfirmed {
		t.Errorf("user = %+v, %v", u, err)
	}
}

// Where the username is the login, an address given at registration is kept out of the account
// until it is confirmed.
func TestUsernameRegistrationWithEmail(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.Open))
	env.addEmailUser("cat", "cat@example.com", true)

	status, body, _ := env.Register(map[string]string{"username": "fox", "email": "Fox@example.com", "password": goodPassword})
	if status != http.StatusCreated || !strings.Contains(body, `"email":""`) {
		t.Fatalf("answered %d %s", status, body)
	}
	u, err := env.Store.UserByUsername(t.Context(), "fox")
	if err != nil {
		t.Fatal(err)
	}
	env.wantEmail(u.ID, "", false)
	env.wantConfirm(tokenIn(t, env.Letter("fox@example.com"), "/confirm"), "confirmed")
	env.wantEmail(u.ID, "fox@example.com", true)

	// Somebody else's address makes no difference to the answer, and nobody is written to.
	status, body, _ = env.Register(map[string]string{"username": "dog", "email": "cat@example.com", "password": goodPassword})
	if status != http.StatusCreated || !strings.Contains(body, `"email":""`) {
		t.Fatalf("taken address: %d %s", status, body)
	}
	env.wantNoLetters()
}

// The service may be restarted with other settings while a registration waits. It is completed
// only if it would still be accepted.
func TestPendingRegistrationNeedsTheModeOfToday(t *testing.T) {
	type config = func(*foxauth.Config)
	closed := func(c *foxauth.Config) { c.Registration, c.Identifier = foxauth.Closed, foxauth.ByEmail }
	byUsername := func(c *foxauth.Config) { c.Registration = foxauth.Open }
	for _, c := range []struct {
		name          string
		before, after config
		invited       bool
		works         bool
	}{
		{"open, then closed", openByEmail, closed, false, false},
		{"open, then by invite", openByEmail, inviteByEmail, false, false},
		{"open, then by username", openByEmail, byUsername, false, false},
		{"invited, then closed", inviteByEmail, closed, true, false},
		{"invited, then open", inviteByEmail, openByEmail, true, true},
		{"invited while open, then by invite", openByEmail, inviteByEmail, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := newTestAuth(t, c.before)
			invite := ""
			if c.invited {
				_, invite = env.newInvite(foxauth.NewInvite{})
			}
			env.registerPending(invite, "fox@example.com", goodPassword)
			token := tokenIn(t, env.Letter("fox@example.com"), "/confirm")

			cfg := foxauth.Config{PublicURL: "http://localhost", Mailer: env.Mailer, Now: env.Clock.Now}
			c.after(&cfg)
			restarted, err := foxauth.New(t.Context(), cfg, env.Store)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			restarted.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/email/confirm", strings.NewReader(fmt.Sprintf(`{"token":%q}`, token))))
			accounts := env.QueryInt(`SELECT COUNT(*) FROM auth_users`)
			if c.works {
				if rec.Code != http.StatusOK || accounts != 1 {
					t.Errorf("answered %d %s, %d accounts", rec.Code, rec.Body, accounts)
				}
				return
			}
			wantError(t, rec.Code, rec.Body.String(), http.StatusNotFound, "link_invalid")
			if accounts != 0 {
				t.Errorf("%d accounts", accounts)
			}
		})
	}
}

func TestOnRegisterErrorAtConfirmationIsInternal(t *testing.T) {
	for _, cause := range []error{foxauth.ErrEmailTaken, foxauth.ErrUsed} {
		t.Run(cause.Error(), func(t *testing.T) {
			opts := sqlite.Options{OnRegister: func(context.Context, *sql.Tx, foxauth.User, json.RawMessage) error {
				return fmt.Errorf("hook says: %w", cause)
			}}
			env := newTestAuthWith(t, inviteByEmail, opts, "&_txlock=immediate")
			_, invite := env.newInvite(foxauth.NewInvite{})
			env.registerPending(invite, "fox@example.com", goodPassword)
			status, body, _ := env.confirm(tokenIn(t, env.Letter("fox@example.com"), "/confirm"))
			wantError(t, status, body, http.StatusInternalServerError, "internal")
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users`); n != 0 {
				t.Errorf("%d accounts", n)
			}
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != 0 {
				t.Error("the invite is used up")
			}
		})
	}
}

func TestChangeEmail(t *testing.T) {
	env := newTestAuth(t, byEmail)
	id := env.addEmailUser("", "old@example.com", true)
	status, body, _ := env.changeEmail("new@example.com", goodPassword)
	wantError(t, status, body, http.StatusUnauthorized, "unauthorized")
	env.SignIn("old@example.com")

	status, body, _ = env.changeEmail("new@example.com", "not the password")
	wantError(t, status, body, http.StatusForbidden, "wrong_password")
	for _, bad := range []string{"", "nope"} {
		status, body, _ = env.changeEmail(bad, goodPassword)
		wantError(t, status, body, http.StatusBadRequest, "invalid_email")
	}
	env.wantNoLetters()

	if status, body, _ := env.changeEmail("New@example.com", goodPassword); status != http.StatusAccepted || body != confirmEmailBody {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantEmail(id, "old@example.com", true)
	token := tokenIn(t, env.Letter("new@example.com"), "/confirm")
	env.Browser().wantConfirm(token, "confirmed") // on any device, signed in or not
	env.wantEmail(id, "new@example.com", true)
	env.wantMe(http.StatusOK)

	status, body, _ = env.confirm(token)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
	if status, _, _ := env.Browser().PostLogin("new@example.com", goodPassword); status != http.StatusOK {
		t.Errorf("sign-in with the new address: %d", status)
	}
}

func TestChangeEmailTakenMeanwhile(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "old@example.com", true)
	env.SignIn("fox")
	env.changeEmail("new@example.com", goodPassword)
	token := tokenIn(t, env.Letter("new@example.com"), "/confirm")
	env.addEmailUser("cat", "new@example.com", true)
	status, body, _ := env.confirm(token)
	wantError(t, status, body, http.StatusConflict, "email_taken")
	env.wantEmail(id, "old@example.com", true)
}

// Asking for somebody else's address is answered like any other, and they are not bothered.
func TestChangeEmailToATakenAddress(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "fox@example.com", true)
	env.addEmailUser("cat", "cat@example.com", true)
	env.SignIn("fox")
	if status, body, _ := env.changeEmail("cat@example.com", goodPassword); status != http.StatusAccepted || body != confirmEmailBody {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantNoLetters()
	env.wantEmail(id, "fox@example.com", true)
}

// The caller's own links must not show either whether an address has an account: the request
// leaves the same tokens and the same letter count behind in both cases.
func TestChangeEmailDoesNotTellWhoIsRegistered(t *testing.T) {
	const own, victim = "mine2@example.com", "victim@example.com"
	for name, before := range map[string]int{"under the letter limit": 0, "over the letter limit": 3} {
		t.Run(name, func(t *testing.T) {
			probe := func(taken bool) (answers []string) {
				env := newTestAuth(t, nil)
				env.addEmailUser("me", "me@example.com", true)
				if taken {
					env.addEmailUser("victim", victim, true)
				}
				env.SignIn("me")
				note := func(status int, body string, _ http.Header) {
					answers = append(answers, fmt.Sprint(status, " ", body))
				}
				for range before {
					note(env.changeEmail(victim, goodPassword))
				}
				env.Letters()
				note(env.changeEmail(own, goodPassword))
				token := tokenIn(t, env.Letter(own), "/confirm")
				note(env.changeEmail(victim, goodPassword))
				note(env.confirm(token))
				return answers
			}
			free, taken := probe(false), probe(true)
			if !slices.Equal(free, taken) {
				t.Errorf("a free address answers\n%q\na taken one\n%q", free, taken)
			}
			// The person asked for another address last, so the older link is dead.
			if last := free[len(free)-1]; !strings.Contains(last, "link_invalid") {
				t.Errorf("the older link answered %s", last)
			}
		})
	}
}

func TestNewerChangeOfAddressEndsTheOlder(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "old@example.com", true)
	env.SignIn("fox")
	env.changeEmail("first@example.com", goodPassword)
	first := tokenIn(t, env.Letter("first@example.com"), "/confirm")
	env.changeEmail("second@example.com", goodPassword)
	second := tokenIn(t, env.Letter("second@example.com"), "/confirm")

	status, body, _ := env.confirm(first)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
	env.wantEmail(id, "old@example.com", true)
	env.wantConfirm(second, "confirmed")
	env.wantEmail(id, "second@example.com", true)
}

// Over the letter limit the last letter for the same address is still the one to use.
func TestChangeEmailOverTheLetterLimitKeepsTheLastLink(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "old@example.com", true)
	env.SignIn("fox")
	var last string
	for range 3 {
		env.changeEmail("new@example.com", goodPassword)
		last = tokenIn(t, env.Letter("new@example.com"), "/confirm")
	}
	if status, body, _ := env.changeEmail("new@example.com", goodPassword); status != http.StatusAccepted || body != confirmEmailBody {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantNoLetters()
	env.wantConfirm(last, "confirmed")
	env.wantEmail(id, "new@example.com", true)
}

func TestChangeEmailIsLimitedPerAccount(t *testing.T) {
	env := newTestAuth(t, nil)
	env.addEmailUser("fox", "", false)
	env.addEmailUser("cat", "", false)
	env.SignIn("fox")
	cat := env.Browser()
	cat.SignIn("cat")
	for i := range 30 {
		if status, body, _ := env.changeEmail(fmt.Sprintf("user%d@example.com", i), goodPassword); status != http.StatusAccepted {
			t.Fatalf("request %d: %d %s", i, status, body)
		}
	}
	for _, password := range []string{goodPassword, "not the password"} { // refused before the password is looked at
		status, body, hdr := env.changeEmail("more@example.com", password)
		wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
		if hdr.Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
	}
	if status, _, _ := cat.changeEmail("more@example.com", goodPassword); status != http.StatusAccepted {
		t.Errorf("another account behind the same address: %d", status)
	}
	env.Clock.Advance(15 * time.Minute)
	if status, _, _ := env.changeEmail("more@example.com", goodPassword); status != http.StatusAccepted {
		t.Errorf("after the window: %d", status)
	}
}

// An account from a time without a mailer may sit on an address it never confirmed, by a typo or
// on purpose. Whoever proves the address gets it; the other account keeps everything else and can
// put it right.
func TestOwnerGetsAnAddressSomebodyNeverConfirmed(t *testing.T) {
	env := newTestAuth(t, openByEmail)
	env.addEmailUser("", "owner@example.com", false)
	older := env.Browser()
	older.SignIn("owner@example.com")
	older.changeEmail("owner@example.com", goodPassword) // asks for a letter
	typo := tokenIn(t, env.Letter("owner@example.com"), "/confirm")

	status, body, _ := env.Register(map[string]string{"email": "owner@example.com", "password": newPassword})
	if status != http.StatusAccepted || body != confirmEmailBody {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantConfirm(tokenIn(t, env.Letter("owner@example.com"), "/confirm"), "registered")
	if status, body, _ := env.Browser().PostLogin("owner@example.com", newPassword); status != http.StatusOK {
		t.Fatalf("the owner's sign-in: %d %s", status, body)
	}
	if status, _, _ := env.Browser().PostLogin("owner@example.com", goodPassword); status != http.StatusUnauthorized {
		t.Errorf("the older account's password opens the owner's account: %d", status)
	}
	status, body, _ = env.confirm(typo)
	wantError(t, status, body, http.StatusConflict, "email_taken")

	if status, body := older.Get("/api/auth/me"); status != http.StatusOK || !strings.Contains(body, `"email":"","email_confirmed":false`) {
		t.Fatalf("the older account: %d %s", status, body)
	}
	// Its login is empty now. Attempts to sign in with an empty login must not count against it.
	for range 10 {
		env.Browser().PostLogin("", "not the password")
	}
	if status, body, _ := older.changeEmail("right@example.com", goodPassword); status != http.StatusAccepted {
		t.Fatalf("the right address: %d %s", status, body)
	}
	env.wantConfirm(tokenIn(t, env.Letter("right@example.com"), "/confirm"), "confirmed")
	if status, body, _ := env.Browser().PostLogin("right@example.com", goodPassword); status != http.StatusOK {
		t.Fatalf("sign-in with the right address: %d %s", status, body)
	}
}

func TestChangeEmailToAnAddressSomebodyNeverConfirmed(t *testing.T) {
	env := newTestAuth(t, nil)
	fox := env.addEmailUser("fox", "fox@example.com", true)
	cat := env.addEmailUser("cat", "shared@example.com", false)
	env.SignIn("fox")
	if status, body, _ := env.changeEmail("shared@example.com", goodPassword); status != http.StatusAccepted || body != confirmEmailBody {
		t.Fatalf("answered %d %s", status, body)
	}
	token := tokenIn(t, env.Letter("shared@example.com"), "/confirm")
	env.wantEmail(cat, "shared@example.com", false) // only a confirmation moves it
	env.wantConfirm(token, "confirmed")
	env.wantEmail(fox, "shared@example.com", true)
	env.wantEmail(cat, "", false)
}

// A token with a user is a change of address, never a registration, even if the user is gone.
func TestConfirmTokenOfAMissingAccount(t *testing.T) {
	env := newTestAuth(t, openByEmail)
	secret := foxauth.NewSecret()
	err := env.Store.CreateToken(t.Context(), "confirm", foxauth.HashSecret(secret), "gone", []byte("fox@example.com"), env.Clock.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	status, body, _ := env.confirm(secret)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

func TestUnconfirmedAddressGetsANewLetter(t *testing.T) {
	env := newTestAuth(t, byEmail)
	id := env.addEmailUser("", "fox@example.com", false)
	env.SignIn("fox@example.com")
	var tokens []string
	for range 2 {
		if status, body, _ := env.changeEmail("fox@example.com", goodPassword); status != http.StatusAccepted {
			t.Fatalf("answered %d %s", status, body)
		}
		tokens = append(tokens, tokenIn(t, env.Letter("fox@example.com"), "/confirm"))
	}
	status, body, _ := env.confirm(tokens[0])
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
	env.wantConfirm(tokens[1], "confirmed")
	env.wantEmail(id, "fox@example.com", true)
}

func TestClearEmail(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "fox@example.com", true)
	env.SignIn("fox")
	env.changeEmail("new@example.com", goodPassword)
	pending := tokenIn(t, env.Letter("new@example.com"), "/confirm")

	status, body, _ := env.changeEmail("", "not the password")
	wantError(t, status, body, http.StatusForbidden, "wrong_password")
	status, body, _ = env.changeEmail("", goodPassword)
	if status != http.StatusOK || !strings.Contains(body, `"email":""`) || !strings.Contains(body, `"username":"fox"`) {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantEmail(id, "", false)
	// The letter sent before must not bring an address back.
	status, body, _ = env.confirm(pending)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

func TestChangeEmailWithoutMailer(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.Mailer = nil })
	id := env.addEmailUser("fox", "old@example.com", true)
	env.addEmailUser("cat", "cat@example.com", true)
	env.SignIn("fox")
	status, body, _ := env.changeEmail("cat@example.com", goodPassword)
	wantError(t, status, body, http.StatusConflict, "email_taken")
	status, body, _ = env.changeEmail("New@example.com", goodPassword)
	if status != http.StatusOK || !strings.Contains(body, `"email":"new@example.com","email_confirmed":false`) {
		t.Fatalf("answered %d %s", status, body)
	}
	env.wantEmail(id, "new@example.com", false)
}

func TestChangeEmailNeedsAPassword(t *testing.T) {
	env := newTestAuth(t, nil)
	env.Login(env.AddUser("oidc", foxauth.RoleUser))
	status, body, _ := env.changeEmail("fox@example.com", "")
	wantError(t, status, body, http.StatusConflict, "no_password")
}

// The same count as at sign-in: a stolen session must not make guessing the password easier.
func TestChangeEmailIsLimitedLikeSignIn(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	env.SignIn("fox")
	for range 10 {
		status, body, _ := env.changeEmail("new@example.com", "not the password")
		wantError(t, status, body, http.StatusForbidden, "wrong_password")
	}
	status, body, _ := env.changeEmail("new@example.com", goodPassword)
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if status, _, _ := env.Browser().PostLogin("fox", goodPassword); status != http.StatusTooManyRequests {
		t.Errorf("sign-in answered %d", status)
	}
}

// A reset link went to the old address, whose mailbox may be the reason for the change.
func TestConfirmingANewAddressEndsResetLinks(t *testing.T) {
	env := newTestAuth(t, nil)
	env.addEmailUser("fox", "old@example.com", true)
	env.SignIn("fox")
	env.changeEmail("new@example.com", goodPassword)
	confirm := tokenIn(t, env.Letter("new@example.com"), "/confirm")
	env.forgot("old@example.com")
	reset := tokenIn(t, env.Letter("old@example.com"), "/reset")

	env.wantConfirm(confirm, "confirmed")
	status, body, _ := env.resetPassword(reset, newPassword)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
}

// Somebody who knew the old password asked to move the account to their own address. The owner
// chooses a new password before the letter is used: the move must die with the old password.
func TestNewPasswordEndsAPendingChangeOfAddress(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "fox@example.com", true)
	stranger := env.Browser()
	stranger.SignIn("fox")
	stranger.changeEmail("stranger@example.com", goodPassword)
	token := tokenIn(t, env.Letter("stranger@example.com"), "/confirm")

	if status, body, _ := env.resetPassword(env.resetToken(id), newPassword); status != http.StatusNoContent {
		t.Fatalf("reset: %d %s", status, body)
	}
	status, body, _ := stranger.confirm(token)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
	env.wantEmail(id, "fox@example.com", true)
}

// The same when the reset finishes right after the stranger's password was checked.
func TestResetDuringChangeOfAddress(t *testing.T) {
	for name, email := range map[string]string{"change": "stranger@example.com", "clear": ""} {
		t.Run(name, func(t *testing.T) {
			env := newTestAuth(t, nil)
			id := env.addEmailUser("fox", "fox@example.com", true)
			stranger := env.Browser()
			stranger.SignIn("fox")
			env.Auth.SetVerify(func(hash, password string) (bool, bool, error) {
				ok, outdated, err := foxauth.CheapVerify(hash, password)
				if status, body, _ := env.resetPassword(env.resetToken(id), newPassword); status != http.StatusNoContent {
					t.Errorf("reset: %d %s", status, body)
				}
				return ok, outdated, err
			})
			status, body, _ := stranger.changeEmail(email, goodPassword)
			wantError(t, status, body, http.StatusForbidden, "wrong_password")
			env.wantNoLetters()
			env.wantEmail(id, "fox@example.com", true)
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 0 {
				t.Errorf("%d links are alive", n)
			}
		})
	}
}

func TestConfirmIsLimitedPerAddress(t *testing.T) {
	env := newTestAuth(t, openByEmail)
	for i := range 32 { // good links are no guesses
		email := fmt.Sprintf("user%d@example.com", i)
		env.registerByEmail(email)
		env.wantConfirm(tokenIn(t, env.Letter(email), "/confirm"), "registered")
		if i == 20 {
			env.Clock.Advance(15 * time.Minute) // registrations have their own limit
		}
	}
	for range 30 {
		status, body, _ := env.confirm(foxauth.NewSecret())
		wantError(t, status, body, http.StatusNotFound, "link_invalid")
	}
	status, body, hdr := env.confirm(foxauth.NewSecret())
	wantError(t, status, body, http.StatusTooManyRequests, "too_many_attempts")
	if hdr.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
}

func TestConfirmLinkLivesFor24Hours(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.addEmailUser("fox", "", true)
	env.SignIn("fox")
	ask := func() string {
		env.changeEmail("new@example.com", goodPassword)
		return tokenIn(t, env.Letter("new@example.com"), "/confirm")
	}
	expired := ask()
	env.Clock.Advance(24 * time.Hour)
	status, body, _ := env.confirm(expired)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")
	token := ask()
	env.Clock.Advance(24*time.Hour - time.Second)
	env.wantConfirm(token, "confirmed")
	env.wantEmail(id, "new@example.com", true)
}

// Mail servers like to repeat the recipient, and a service's own mailer may repeat the letter.
func TestFailedLetterIsLoggedWithoutSecrets(t *testing.T) {
	var logs syncBuilder
	env := newTestAuth(t, func(c *foxauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	env.addEmailUser("fox", "red.fox@example.com", true)
	var token string
	env.Mailer.onSend = func(_ context.Context, m foxauth.Message) error {
		link := linkPattern.FindString(m.Text)
		_, token, _ = strings.Cut(link, "#token=")
		return fmt.Errorf("550 no mailbox <Red.Fox@example.com> for %s (%s)", link, token)
	}
	if status, _, _ := env.forgot("red.fox@example.com"); status != http.StatusAccepted {
		t.Fatalf("answered %d", status)
	}
	env.Auth.Wait()
	got := logs.String()
	if !strings.Contains(got, "550 no mailbox") || !strings.Contains(got, "example.com") {
		t.Errorf("the failure is not in the log: %q", got)
	}
	if token == "" || strings.Contains(got, token) || strings.Contains(strings.ToLower(got), "red.fox") {
		t.Errorf("the log gives away the link or the address: %q", got)
	}
}

func TestRedactLetter(t *testing.T) {
	const link = "https://example.com/reset#token=s3cret"
	for _, c := range []struct{ to, in, want string }{
		{"a@example.com", "550 a mailbox at A@Example.com is unavailable, cannot say a name", "550 [redacted] mailbox at [redacted]@Example.com is unavailable, cannot say [redacted] name"},
		{"red.fox@example.com", "unknown user red.fox; red.fox@relay.example.net", "unknown user [redacted]; [redacted]@relay.example.net"},
		{"fox+tag+@example.com", "no fox+tag+ here, foxes stay", "no [redacted] here, foxes stay"},
		{"fox@example.com", "cannot post " + link + " (s3cret)", "cannot post [redacted] ([redacted])"},
	} {
		if got := foxauth.RedactLetter(c.in, c.to, link); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.to, got, c.want)
		}
	}
}

func TestDefaultMailText(t *testing.T) {
	a, err := foxauth.New(t.Context(), foxauth.Config{
		PublicURL: "https://example.com", SiteName: "Fox Den", ConfirmTTL: 90 * time.Minute, ResetTTL: time.Hour,
	}, stubStore{})
	if err != nil {
		t.Fatal(err)
	}
	for kind, lifetime := range map[foxauth.MailKind]string{
		foxauth.MailReset: "for 1 hour.", foxauth.MailConfirm: "for 90 minutes.", foxauth.MailAlreadyRegistered: "",
	} {
		const link = "https://example.com/x#token=abc"
		subject, text := a.Config().MailText(kind, link)
		if !strings.Contains(subject, "Fox Den") || !strings.Contains(text, "Fox Den") {
			t.Errorf("%s does not name the site: %q, %q", kind, subject, text)
		}
		for _, want := range []string{link, lifetime, "ignore this letter"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q: %q", kind, want, text)
			}
		}
	}

	// Without a name the host stands in for it.
	a, _ = foxauth.New(t.Context(), foxauth.Config{PublicURL: "https://example.com"}, stubStore{})
	if subject, text := a.Config().MailText(foxauth.MailReset, "x"); !strings.Contains(subject, "example.com") || !strings.Contains(text, "for 24 hours.") {
		t.Errorf("%q, %q", subject, text)
	}
}

func TestOwnMailText(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) {
		c.MailText = func(kind foxauth.MailKind, link string) (string, string) {
			return "about " + string(kind), "go to " + link
		}
	})
	env.addEmailUser("fox", "fox@example.com", true)
	env.forgot("fox@example.com")
	m := env.Letter("fox@example.com")
	if m.Subject != "about reset" || !strings.HasPrefix(m.Text, "go to http://localhost/reset#token=") {
		t.Errorf("letter = %+v", m)
	}
}
