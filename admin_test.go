package foxauth_test

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// adminBrowser makes a password admin and returns a browser signed in as it.
func (e *testEnv) adminBrowser(username string) (*testEnv, string) {
	e.t.Helper()
	id := e.addUserWithHash(username, "", goodHash())
	if err := e.Store.SyncRole(e.t.Context(), id, foxauth.RoleAdmin); err != nil {
		e.t.Fatal(err)
	}
	b := e.Browser()
	b.SignIn(username)
	return b, id
}

func TestAdminRoutesNeedAnAdmin(t *testing.T) {
	env := newTestAuth(t, nil)
	env.AddPasswordUser("fox", "")
	routes := [][2]string{
		{http.MethodGet, "/api/auth/admin/users"},
		{http.MethodPut, "/api/auth/admin/users/x/role"},
		{http.MethodDelete, "/api/auth/admin/users/x"},
		{http.MethodPost, "/api/auth/admin/users/x/reset-link"},
	}
	for _, r := range routes {
		if status, _, _ := env.Send(r[0], r[1], `{"role":"user"}`); status != http.StatusUnauthorized {
			t.Errorf("visitor: %s %s answered %d", r[0], r[1], status)
		}
	}
	env.SignIn("fox")
	for _, r := range routes {
		if status, _, _ := env.Send(r[0], r[1], `{"role":"user"}`); status != http.StatusForbidden {
			t.Errorf("user: %s %s answered %d", r[0], r[1], status)
		}
	}
}

func TestAdminListsUsers(t *testing.T) {
	env := newTestAuth(t, nil)
	admin, _ := env.adminBrowser("boss")
	env.Clock.Advance(time.Second) // users are listed oldest first; ties would fall to the random ids
	env.AddPasswordUser("fox", "fox@example.com")
	status, body, _ := admin.Send(http.MethodGet, "/api/auth/admin/users", "")
	if status != http.StatusOK {
		t.Fatalf("answered %d %s", status, body)
	}
	var users []struct {
		Username, Email, Role string
		HasPassword           bool `json:"has_password"`
	}
	if err := json.Unmarshal([]byte(body), &users); err != nil || len(users) != 2 {
		t.Fatalf("%s: %v", body, err)
	}
	if users[0].Username != "boss" || users[0].Role != "admin" || users[1].Email != "fox@example.com" || !users[1].HasPassword {
		t.Errorf("got %+v", users)
	}
}

func TestAdminSetsRole(t *testing.T) {
	env := newTestAuth(t, nil)
	admin, _ := env.adminBrowser("boss")
	id := env.AddPasswordUser("fox", "")

	status, body, _ := admin.Send(http.MethodPut, "/api/auth/admin/users/"+id+"/role", `{"role":"admin"}`)
	var u struct{ ID, Role string }
	if err := json.Unmarshal([]byte(body), &u); status != http.StatusOK || err != nil || u.ID != id || u.Role != "admin" {
		t.Fatalf("answered %d %s", status, body)
	}
	if got, _ := env.Store.UserByID(t.Context(), id); got.Role != foxauth.RoleAdmin {
		t.Errorf("stored role %q", got.Role)
	}

	status, body, _ = admin.Send(http.MethodPut, "/api/auth/admin/users/"+id+"/role", `{"role":"root"}`)
	wantError(t, status, body, http.StatusBadRequest, "invalid_role")
	status, body, _ = admin.Send(http.MethodPut, "/api/auth/admin/users/"+id+"/role", `{}`)
	wantError(t, status, body, http.StatusBadRequest, "invalid_role")
	status, body, _ = admin.Send(http.MethodPut, "/api/auth/admin/users/nobody/role", `{"role":"user"}`)
	wantError(t, status, body, http.StatusNotFound, "not_found")
}

func TestLastAdminStays(t *testing.T) {
	env := newTestAuth(t, nil)
	admin, id := env.adminBrowser("boss")

	status, body, _ := admin.Send(http.MethodPut, "/api/auth/admin/users/"+id+"/role", `{"role":"user"}`)
	wantError(t, status, body, http.StatusConflict, "last_admin")
	status, body, _ = admin.Send(http.MethodDelete, "/api/auth/admin/users/"+id, "")
	wantError(t, status, body, http.StatusConflict, "last_admin")
	admin.wantMe(http.StatusOK)

	// With a second admin, an admin may step down.
	deputy, second := env.adminBrowser("deputy")
	if status, body, _ := admin.Send(http.MethodPut, "/api/auth/admin/users/"+id+"/role", `{"role":"user"}`); status != http.StatusOK {
		t.Fatalf("answered %d %s", status, body)
	}
	// And now the deputy is the last one.
	status, body, _ = deputy.Send(http.MethodDelete, "/api/auth/admin/users/"+second, "")
	wantError(t, status, body, http.StatusConflict, "last_admin")
}

func TestAdminMayDeleteThemselvesWhenNotLast(t *testing.T) {
	env := newTestAuth(t, nil)
	admin, id := env.adminBrowser("boss")
	env.adminBrowser("deputy")
	if status, body, _ := admin.Send(http.MethodDelete, "/api/auth/admin/users/"+id, ""); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	admin.wantMe(http.StatusUnauthorized)
}

func TestDeletedUserSignedOut(t *testing.T) {
	env := newTestAuth(t, nil)
	admin, _ := env.adminBrowser("boss")
	id := env.AddPasswordUser("fox", "")
	fox := env.Browser()
	fox.SignIn("fox")
	token := env.resetToken(id)

	if status, body, _ := admin.Send(http.MethodDelete, "/api/auth/admin/users/"+id, ""); status != http.StatusNoContent {
		t.Fatalf("answered %d %s", status, body)
	}
	fox.wantMe(http.StatusUnauthorized)
	if status, _, _ := env.Browser().PostLogin("fox", goodPassword); status != http.StatusUnauthorized {
		t.Errorf("sign-in of a deleted user answered %d", status)
	}
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_tokens`); n != 0 {
		t.Errorf("%d tokens left", n)
	}
	status, body, _ := env.resetPassword(token, newPassword)
	wantError(t, status, body, http.StatusNotFound, "link_invalid")

	status, body, _ = admin.Send(http.MethodDelete, "/api/auth/admin/users/"+id, "")
	wantError(t, status, body, http.StatusNotFound, "not_found")
}

func TestAdminResetLink(t *testing.T) {
	env := newTestAuth(t, nil)
	admin, _ := env.adminBrowser("boss")
	id := env.AddPasswordUser("fox", "")

	status, body, _ := admin.Send(http.MethodPost, "/api/auth/admin/users/"+id+"/reset-link", "")
	var out struct{ Link string }
	if err := json.Unmarshal([]byte(body), &out); status != http.StatusOK || err != nil {
		t.Fatalf("answered %d %s", status, body)
	}
	if status, body, _ := env.resetPassword(tokenOf(t, out.Link), newPassword); status != http.StatusNoContent {
		t.Fatalf("the link does not work: %d %s", status, body)
	}

	status, body, _ = admin.Send(http.MethodPost, "/api/auth/admin/users/nobody/reset-link", "")
	wantError(t, status, body, http.StatusNotFound, "not_found")
	oidc := env.AddUser("oidc", foxauth.RoleUser)
	status, body, _ = admin.Send(http.MethodPost, "/api/auth/admin/users/"+oidc+"/reset-link", "")
	wantError(t, status, body, http.StatusConflict, "no_password")
}

// Two admins demoting each other at the same moment, over HTTP: one admin must remain.
func TestAdminsDemotingEachOther(t *testing.T) {
	env := newTestAuth(t, nil)
	a, aID := env.adminBrowser("alice")
	b, bID := env.adminBrowser("bob")
	var wg sync.WaitGroup
	for _, c := range []struct {
		browser *testEnv
		target  string
	}{{a, bID}, {b, aID}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.browser.Send(http.MethodPut, "/api/auth/admin/users/"+c.target+"/role", `{"role":"user"}`)
		}()
	}
	wg.Wait()
	if n := env.QueryInt(`SELECT COUNT(*) FROM auth_users WHERE role = 'admin'`); n != 1 {
		t.Fatalf("%d admins, want 1", n)
	}
}
