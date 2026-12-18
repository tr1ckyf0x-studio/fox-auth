package foxauth

import (
	"errors"
	"net/http"
)

func (a *Auth) registerAdminRoutes() {
	a.admin("GET /admin/users", a.handleAdminUsers)
	a.admin("PUT /admin/users/{id}/role", a.handleSetRole)
	a.admin("DELETE /admin/users/{id}", a.handleDeleteUser)
	a.admin("POST /admin/users/{id}/reset-link", a.handleAdminResetLink)
}

func (a *Auth) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.store.Users(r.Context())
	if err != nil {
		a.fail(w, r, "list users", err)
		return
	}
	out := make([]apiUser, 0, len(users))
	for _, u := range users {
		out = append(out, newAPIUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

// userChangeError answers for the errors that SetRole and DeleteUser share. It returns false
// when err is nil, so the caller goes on.
func (a *Auth) userChangeError(w http.ResponseWriter, r *http.Request, what string, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrLastAdmin):
		writeError(w, http.StatusConflict, "last_admin")
	default:
		a.fail(w, r, what, err)
	}
	return true
}

func (a *Auth) handleSetRole(w http.ResponseWriter, r *http.Request) {
	var req struct{ Role Role }
	if !readJSON(w, r, &req) {
		return
	}
	if req.Role != RoleUser && req.Role != RoleAdmin {
		writeError(w, http.StatusBadRequest, "invalid_role")
		return
	}
	id := r.PathValue("id")
	if a.userChangeError(w, r, "set role", a.store.SetRole(r.Context(), id, req.Role)) {
		return
	}
	user, err := a.store.UserByID(r.Context(), id)
	if a.userChangeError(w, r, "read user", err) {
		return
	}
	writeJSON(w, http.StatusOK, newAPIUser(user))
}

func (a *Auth) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if a.userChangeError(w, r, "delete user", a.store.DeleteUser(r.Context(), r.PathValue("id"))) {
		return
	}
	noContent(w)
}

func (a *Auth) handleAdminResetLink(w http.ResponseWriter, r *http.Request) {
	link, err := a.ResetLink(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, ErrNoPassword):
		writeError(w, http.StatusConflict, "no_password")
	case a.userChangeError(w, r, "make reset link", err):
	default:
		writeJSON(w, http.StatusOK, struct {
			Link string `json:"link"`
		}{link})
	}
}
