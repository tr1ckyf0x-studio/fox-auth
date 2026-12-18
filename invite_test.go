package foxauth_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

func TestCreateInvite(t *testing.T) {
	env := newTestAuth(t, nil)
	inv, link, err := env.Auth.CreateInvite(t.Context(), foxauth.User{ID: "admin-1"}, foxauth.NewInvite{Note: "for Ann"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Role != foxauth.RoleUser || inv.Note != "for Ann" || inv.CreatedBy != "admin-1" || inv.Setup {
		t.Errorf("invite = %+v", inv)
	}
	if want := env.Clock.Now().Add(7 * 24 * time.Hour); !inv.ExpiresAt.Equal(want) {
		t.Errorf("expires %v, want %v", inv.ExpiresAt, want)
	}
	if !strings.HasPrefix(link, "http://localhost/invite#token=") {
		t.Errorf("link = %q", link)
	}
	got, err := env.Store.InviteByHash(t.Context(), foxauth.HashSecret(tokenOf(t, link)))
	if err != nil || got.ID != inv.ID {
		t.Errorf("by hash: %+v, %v", got, err)
	}
}

func TestCreateInviteRefusesBadInput(t *testing.T) {
	env := newTestAuth(t, nil)
	for name, in := range map[string]foxauth.NewInvite{
		"role":        {Role: "root"},
		"long note":   {Note: strings.Repeat("x", 201)},
		"bad data":    {Data: json.RawMessage(`{nope`)},
		"large data":  {Data: json.RawMessage(`"` + strings.Repeat("x", 16<<10) + `"`)},
		"empty value": {Data: json.RawMessage(`   `)},
	} {
		if _, _, err := env.Auth.CreateInvite(t.Context(), foxauth.User{}, in); !errors.Is(err, foxauth.ErrInvalidInvite) {
			t.Errorf("%s: %v, want ErrInvalidInvite", name, err)
		}
	}
	// The limits themselves are fine.
	ok := foxauth.NewInvite{Note: strings.Repeat("я", 200), Data: json.RawMessage(`"` + strings.Repeat("x", 16<<10-2) + `"`)}
	if _, _, err := env.Auth.CreateInvite(t.Context(), foxauth.User{}, ok); err != nil {
		t.Errorf("at the limits: %v", err)
	}
}

func TestInviteListHidesToken(t *testing.T) {
	env := newTestAuth(t, nil)
	admin := env.AddUser("boss", foxauth.RoleAdmin)
	env.Login(admin)

	status, body, _ := env.Post("/api/auth/admin/invites", `{"note":"for Ann","role":"admin","data":{"team":"red"}}`)
	if status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, body)
	}
	var created struct {
		Invite map[string]any
		Link   string
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	token := tokenOf(t, created.Link)
	if created.Invite["role"] != "admin" || created.Invite["note"] != "for Ann" || created.Invite["created_by"] != admin ||
		created.Invite["used_at"] != nil || created.Invite["used_by"] != "" {
		t.Errorf("invite = %v", created.Invite)
	}
	if d, _ := json.Marshal(created.Invite["data"]); string(d) != `{"team":"red"}` {
		t.Errorf("data = %s", d)
	}
	if _, err := time.Parse(time.RFC3339, created.Invite["expires_at"].(string)); err != nil {
		t.Errorf("expires_at: %v", err)
	}

	status, list := env.Get("/api/auth/admin/invites")
	if status != http.StatusOK || strings.Contains(list, token) || strings.Contains(list, "token") {
		t.Errorf("list: %d %s", status, list)
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(list), &items); err != nil || len(items) != 1 || items[0]["id"] != created.Invite["id"] {
		t.Errorf("list = %s, %v", list, err)
	}
}

func TestInviteListIsEmptyArrayAndNeedsAdmin(t *testing.T) {
	env := newTestAuth(t, nil)
	status, body := env.Get("/api/auth/admin/invites")
	wantError(t, status, body, http.StatusUnauthorized, "unauthorized")

	env.Login(env.AddUser("plain", foxauth.RoleUser))
	status, body = env.Get("/api/auth/admin/invites")
	wantError(t, status, body, http.StatusForbidden, "forbidden")
	status, body, _ = env.Post("/api/auth/admin/invites", `{}`)
	wantError(t, status, body, http.StatusForbidden, "forbidden")

	env.Client.Jar.SetCookies(mustURL(t, env.Server.URL), nil)
	env.Login(env.AddUser("boss", foxauth.RoleAdmin))
	if status, body := env.Get("/api/auth/admin/invites"); status != 200 || strings.TrimSpace(body) != "[]" {
		t.Errorf("empty list: %d %q", status, body)
	}
}

func TestAdminCreateInviteValidates(t *testing.T) {
	env := newTestAuth(t, nil)
	env.Login(env.AddUser("boss", foxauth.RoleAdmin))
	status, body, _ := env.Post("/api/auth/admin/invites", `{"role":"root"}`)
	wantError(t, status, body, http.StatusBadRequest, "invalid_invite")
	status, body, _ = env.Post("/api/auth/admin/invites", `{"unknown":1}`)
	wantError(t, status, body, http.StatusBadRequest, "bad_request")
}

func TestRevokeInvite(t *testing.T) {
	env := newTestAuth(t, withMode(foxauth.InviteOnly))
	env.Login(env.AddUser("boss", foxauth.RoleAdmin))
	del := func(id string) (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, env.Server.URL+"/api/auth/admin/invites/"+id, nil)
		return env.Do(req)
	}

	unused, _ := env.newInvite(foxauth.NewInvite{})
	if status, body := del(unused.ID); status != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", status, body)
	}
	status, body := del(unused.ID)
	wantError(t, status, body, http.StatusNotFound, "not_found")

	// A used invite stays as a record.
	used, token := env.newInvite(foxauth.NewInvite{})
	if status, body, _ := env.Register(reg(token, "member")); status != http.StatusCreated {
		t.Fatalf("registration: %d %s", status, body)
	}
	// Registering signed the client in as the new user; become an admin again.
	env.Client.Jar.SetCookies(mustURL(t, env.Server.URL), nil)
	env.Login(env.AddUser("boss2", foxauth.RoleAdmin))
	status, body = del(used.ID)
	wantError(t, status, body, http.StatusConflict, "invite_used")

	status, list := env.Get("/api/auth/admin/invites")
	var items []struct {
		UsedAt *string `json:"used_at"`
		UsedBy string  `json:"used_by"`
	}
	if err := json.Unmarshal([]byte(list), &items); err != nil || status != 200 || len(items) != 1 || items[0].UsedAt == nil || items[0].UsedBy == "" {
		t.Errorf("list after use: %d %s %v", status, list, err)
	}
}

// An admin who is removed must not come back with an invite they made while they were one.
func TestAdminInviteNeedsItsCreatorToBeAnAdmin(t *testing.T) {
	invite := func(t *testing.T, env *testEnv, by string, role foxauth.Role) string {
		t.Helper()
		_, link, err := env.Auth.CreateInvite(t.Context(), foxauth.User{ID: by}, foxauth.NewInvite{Role: role})
		if err != nil {
			t.Fatal(err)
		}
		return tokenOf(t, link)
	}
	for name, remove := range map[string]func(env *testEnv, id string) error{
		"demoted":  func(env *testEnv, id string) error { return env.Store.SetRole(env.t.Context(), id, foxauth.RoleUser) },
		"deleted":  func(env *testEnv, id string) error { return env.Store.DeleteUser(env.t.Context(), id) },
		"shut out": func(env *testEnv, id string) error { return env.Store.ShutOut(env.t.Context(), id, true) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestAuth(t, withMode(foxauth.InviteOnly))
			env.AddUser("boss", foxauth.RoleAdmin)
			id := env.AddUser("deputy", foxauth.RoleAdmin)
			checked, raced := invite(t, env, id, foxauth.RoleAdmin), invite(t, env, id, foxauth.RoleAdmin)
			forUser := invite(t, env, id, foxauth.RoleUser)
			if status, body, _ := env.postJSON("/api/auth/invite/check", map[string]string{"token": checked}); status != http.StatusOK {
				t.Fatalf("while the creator is an admin: %d %s", status, body)
			}

			// Removed between the look at the invite and the moment it is claimed.
			env.Store.beforeRegister = func() {
				if err := remove(env, id); err != nil {
					t.Error(err)
				}
			}
			status, body, _ := env.Register(reg(raced, "back"))
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")
			env.Store.beforeRegister = nil

			status, body, _ = env.postJSON("/api/auth/invite/check", map[string]string{"token": checked})
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")
			status, body, _ = env.Register(reg(checked, "back"))
			wantError(t, status, body, http.StatusNotFound, "invite_invalid")
			if n := env.QueryInt(`SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != 0 {
				t.Errorf("%d invites spent", n)
			}

			if status, body, _ := env.Register(reg(forUser, "friend")); status != http.StatusCreated {
				t.Errorf("an invite for a user: %d %s", status, body)
			}
		})
	}
}

// The look must refuse before the password is hashed and before a letter goes out.
func TestAdminInviteOfARemovedAdminByEmail(t *testing.T) {
	env := newTestAuth(t, inviteByEmail)
	env.AddUser("boss", foxauth.RoleAdmin)
	id := env.AddUser("deputy", foxauth.RoleAdmin)
	_, link, err := env.Auth.CreateInvite(t.Context(), foxauth.User{ID: id}, foxauth.NewInvite{Role: foxauth.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	token := tokenOf(t, link)
	fields := map[string]string{"token": token, "email": "back@example.com", "password": goodPassword}
	if status, body, _ := env.Register(fields); status != http.StatusAccepted {
		t.Fatalf("answered %d %s", status, body)
	}
	letter := tokenOf(t, linkIn(t, env.Letter("back@example.com")))

	if err := env.Store.SetRole(t.Context(), id, foxauth.RoleUser); err != nil {
		t.Fatal(err)
	}
	status, body, _ := env.confirm(letter)
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	status, body, _ = env.Register(fields)
	wantError(t, status, body, http.StatusNotFound, "invite_invalid")
	env.wantNoLetters()
}
