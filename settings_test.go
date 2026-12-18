package foxauth_test

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// addAdmin stores an admin the way an earlier configuration of the service may have left one.
func (e *testEnv) addAdmin(nu foxauth.NewUser) {
	e.t.Helper()
	nu.ID, nu.Role, nu.CreatedAt = foxauth.NewID(), foxauth.RoleAdmin, e.Clock.Now()
	if _, err := e.Store.CreateUser(e.t.Context(), nu); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) setupLink() string {
	e.t.Helper()
	link, err := e.Auth.SetupLink(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return link
}

// A change of settings can leave every admin without a way in. The setup link is the way back then, and it
// must work by every way to register.
func TestSetupLinkWhenNoAdminCanSignIn(t *testing.T) {
	provider := newFakeProvider(t)
	fromOldProvider := foxauth.NewUser{User: foxauth.User{Username: "boss"}, Issuer: "https://old.example.com", Subject: "sub-1"}
	byUsername := foxauth.NewUser{User: foxauth.User{Username: "boss"}, PasswordHash: goodHash()}
	byAddress := foxauth.NewUser{User: foxauth.User{Email: "boss@example.com"}, PasswordHash: goodHash()}

	register := func(env *testEnv, token string) {
		if status, body, _ := env.Register(reg(token, "root")); status != http.StatusCreated {
			env.t.Fatalf("answered %d %s", status, body)
		}
	}
	for name, c := range map[string]struct {
		admin    foxauth.NewUser
		settings func(*foxauth.Config)
		register func(env *testEnv, token string)
	}{
		"OIDC switched off": {fromOldProvider, nil, register},
		"another issuer": {fromOldProvider, provider.configure, func(env *testEnv, token string) {
			env.wantRedirect(provider.approve(env.beginWithInvite(token), otto()), "/welcome")
		}},
		"by username, then by email": {byUsername, byEmail, func(env *testEnv, token string) {
			env.registerPending(token, "root@example.com", goodPassword)
			if status, body, _ := env.confirm(tokenOf(env.t, linkIn(env.t, env.Letter("root@example.com")))); status != http.StatusOK {
				env.t.Fatalf("answered %d %s", status, body)
			}
			env.SignIn("root@example.com")
		}},
		"by email, then by username": {byAddress, nil, register},
	} {
		t.Run(name, func(t *testing.T) {
			var logs syncBuilder
			env := newTestAuth(t, func(cfg *foxauth.Config) {
				if c.settings != nil {
					c.settings(cfg)
				}
				cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			})
			provider.clock = env.Clock
			env.addAdmin(c.admin)
			link := env.setupLink()
			if link == "" {
				t.Fatal("no setup link, although no admin can sign in")
			}
			if got := logs.String(); strings.Count(got, "level=WARN") != 1 || !strings.Contains(got, "admins=1") ||
				!strings.Contains(got, "Identifier") || !strings.Contains(got, "OIDC") {
				t.Errorf("log = %q", got)
			}
			if status, body, _ := env.postJSON("/api/auth/invite/check", map[string]string{"token": tokenOf(t, link)}); status != http.StatusOK {
				t.Errorf("check answered %d %s", status, body)
			}
			c.register(env, tokenOf(t, link))
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users WHERE role = 'admin'`); n != 2 {
				t.Errorf("%d admins, want the old and the new one", n)
			}
			if link := env.setupLink(); link != "" {
				t.Error("another setup link, although the new admin can sign in")
			}
		})
	}
}

func TestNoSetupLinkWhileAnAdminCanSignIn(t *testing.T) {
	provider := newFakeProvider(t)
	byUsername := foxauth.NewUser{User: foxauth.User{Username: "boss"}, PasswordHash: goodHash()}
	byAddress := foxauth.NewUser{User: foxauth.User{Email: "boss@example.com"}, PasswordHash: goodHash()}
	fromProvider := foxauth.NewUser{User: foxauth.User{Username: "otto"}, Issuer: provider.Issuer, Subject: "sub-1"}
	for name, c := range map[string]struct {
		settings func(*foxauth.Config)
		able     foxauth.NewUser
		unable   foxauth.NewUser
	}{
		"password and username": {nil, byUsername, byAddress},
		"password and address":  {byEmail, byAddress, byUsername},
		"the provider":          {all(byEmail, provider.configure), fromProvider, byUsername},
	} {
		t.Run(name, func(t *testing.T) {
			var logs syncBuilder
			env := newTestAuth(t, func(cfg *foxauth.Config) {
				if c.settings != nil {
					c.settings(cfg)
				}
				cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			})
			first := env.setupLink() // nobody is there yet, which is worth no warning
			if first == "" || logs.String() != "" {
				t.Fatalf("link %q, log %q", first, logs.String())
			}
			env.addAdmin(c.unable)
			env.addAdmin(c.able)
			if link := env.setupLink(); link != "" {
				t.Error("a setup link, although an admin can sign in")
			}
			if logs.String() != "" {
				t.Errorf("log = %q", logs.String())
			}
			// The link from before is dead.
			status, body, _ := env.postJSON("/api/auth/invite/check", map[string]string{"token": tokenOf(t, first)})
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")
		})
	}
}

// The claim decides, not the look before it.
func TestSetupLinkDiesWhileItIsUsed(t *testing.T) {
	env := newTestAuth(t, nil)
	token := tokenOf(t, env.setupLink())
	env.Store.beforeRegister = func() {
		env.addAdmin(foxauth.NewUser{User: foxauth.User{Username: "boss"}, PasswordHash: goodHash()})
	}
	status, body, _ := env.Register(reg(token, "root"))
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
}
