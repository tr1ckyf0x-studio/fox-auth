package foxauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxDisplayName = 100

func (a *Auth) registerInviteRoutes() {
	a.public("POST /invite/check", a.handleInviteCheck)
	a.public("POST /register", a.handleRegister)
	a.admin("GET /admin/invites", a.handleListInvites)
	a.admin("POST /admin/invites", a.handleCreateInvite)
	a.admin("DELETE /admin/invites/{id}", a.handleRevokeInvite)
}

// apiInvite is how an invite looks to the front end, never with its secret.
type apiInvite struct {
	ID        string          `json:"id"`
	Note      string          `json:"note"`
	Role      Role            `json:"role"`
	Data      json.RawMessage `json:"data"` // null when the invite carries none
	CreatedBy string          `json:"created_by"`
	UsedBy    string          `json:"used_by"`
	CreatedAt string          `json:"created_at"`
	ExpiresAt string          `json:"expires_at"`
	UsedAt    *string         `json:"used_at"`
}

func newAPIInvite(inv Invite) apiInvite {
	out := apiInvite{
		ID: inv.ID, Note: inv.Note, Role: inv.Role, Data: inv.Data, CreatedBy: inv.CreatedBy, UsedBy: inv.UsedBy,
		CreatedAt: inv.CreatedAt.UTC().Format(time.RFC3339),
		ExpiresAt: inv.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if !inv.UsedAt.IsZero() {
		used := inv.UsedAt.UTC().Format(time.RFC3339)
		out.UsedAt = &used
	}
	return out
}

// takeInviteAttempt counts one attempt against the address, shared by /register and
// /invite/check: both let a visitor try tokens. Answers 429 and returns false when over.
func (a *Auth) takeInviteAttempt(w http.ResponseWriter, key string) bool {
	ok, retry := a.byInvite.take(key)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int((retry+time.Second-1)/time.Second))))
		writeError(w, http.StatusTooManyRequests, "too_many_attempts")
	}
	return ok
}

func (a *Auth) handleInviteCheck(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token string }
	if !readJSON(w, r, &req) {
		return
	}
	if !a.takeInviteAttempt(w, addressKey(a.clientIP(r))) {
		return
	}
	// Looking is not using: the invite stays as it was. Closed mode accepts setup links only.
	inv, ok, err := a.inviteByToken(r.Context(), req.Token)
	if err == nil && ok {
		ok, err = a.usable(r.Context(), inv)
		ok = ok && (a.cfg.Registration != Closed || inv.Setup)
	}
	switch {
	case err != nil:
		a.fail(w, r, "check invite", err)
	case !ok:
		writeError(w, http.StatusNotFound, "invite_invalid")
	default:
		writeJSON(w, http.StatusOK, struct{}{})
	}
}

func (a *Auth) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token, Username, Email, Password string
		DisplayName                      string `json:"display_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	// Open sign-up by email needs the confirmation letter, which comes with the mailer (task 7).
	if a.cfg.Registration == Open && a.cfg.Identifier == ByEmail {
		writeError(w, http.StatusNotImplemented, "not_implemented")
		return
	}

	key := addressKey(a.clientIP(r))
	if !a.takeInviteAttempt(w, key) {
		return
	}

	if !a.checkRegistrationMode(w, r, req.Token) {
		return
	}
	nu, ok := a.newRegistrant(w, req.Username, req.Email, req.DisplayName, req.Password)
	if !ok {
		return
	}

	var inviteHash []byte
	if req.Token != "" {
		inv, found, err := a.inviteByToken(r.Context(), req.Token)
		if err == nil && found {
			found, err = a.usable(r.Context(), inv)
		}
		if err != nil {
			a.fail(w, r, "look up invite", err)
			return
		}
		if !found {
			writeError(w, http.StatusNotFound, "invite_invalid")
			return
		}
		inviteHash = hashSecret(req.Token)
	}

	// Only now the slow hash: a request that was going to fail anyway must not cost 64 MiB and
	// a hash slot. It is outside the transaction, which would hold the write lock meanwhile.
	hash, err := hashPassword(req.Password)
	if err != nil {
		a.fail(w, r, "hash password", err)
		return
	}
	nu.PasswordHash = hash
	nu.ID, nu.CreatedAt, nu.Role = newID(), a.cfg.Now(), RoleUser

	user, err := a.store.Register(r.Context(), nu, inviteHash)
	switch {
	case errors.Is(err, ErrUsernameTaken):
		writeError(w, http.StatusConflict, "username_taken")
		return
	case errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, "email_taken")
		return
	case errors.Is(err, ErrUsed), errors.Is(err, ErrNotFound): // spent, expired or revoked since the look
		writeError(w, http.StatusNotFound, "invite_invalid")
		return
	case err != nil:
		a.fail(w, r, "register", err)
		return
	}

	// As at sign-in: the new session first, then the old one goes.
	if err := a.startSession(w, r, user.ID); err != nil {
		a.fail(w, r, "start session after registration", err)
		return
	}
	if err := a.endCurrentSession(r); err != nil {
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: end old session", "error", err)
	}
	// A registration is no guess at a token.
	a.byInvite.giveBack(key)
	writeJSON(w, http.StatusCreated, newAPIUser(user))
}

// checkRegistrationMode answers 403 when the mode does not allow this visitor to register.
func (a *Auth) checkRegistrationMode(w http.ResponseWriter, r *http.Request, token string) bool {
	switch a.cfg.Registration {
	case InviteOnly:
		if token == "" {
			writeError(w, http.StatusForbidden, "invite_required")
			return false
		}
	case Closed:
		// Only a setup link gets in. Any other token, known or not, is told the same thing.
		allowed := false
		if token != "" {
			inv, found, err := a.inviteByToken(r.Context(), token)
			if err != nil {
				a.fail(w, r, "look up invite", err)
				return false
			}
			allowed = found && inv.Setup
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "registration_closed")
			return false
		}
	}
	return true
}

// newRegistrant checks what the visitor typed and builds the user from it, without id, role,
// time or password hash. On a bad input it has answered and returns false.
func (a *Auth) newRegistrant(w http.ResponseWriter, username, email, displayName, password string) (NewUser, bool) {
	var u User
	var err error
	if a.cfg.Identifier == ByEmail {
		if username != "" {
			writeError(w, http.StatusBadRequest, "bad_request")
			return NewUser{}, false
		}
		if u.Email, err = normalizeEmail(email); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_email")
			return NewUser{}, false
		}
	} else {
		if u.Username, err = normalizeUsername(username); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_username")
			return NewUser{}, false
		}
		// An email is optional here, and unconfirmed: nobody has shown they own it.
		if email != "" {
			if u.Email, err = normalizeEmail(email); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_email")
				return NewUser{}, false
			}
		}
	}
	switch checkPolicy(password) {
	case ErrPasswordTooShort:
		writeError(w, http.StatusBadRequest, "password_too_short")
		return NewUser{}, false
	case ErrPasswordTooLong:
		writeError(w, http.StatusBadRequest, "password_too_long")
		return NewUser{}, false
	}
	if u.DisplayName, err = cleanDisplayName(displayName); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_display_name")
		return NewUser{}, false
	}
	return NewUser{User: u}, true
}

var errDisplayName = errors.New("foxauth: invalid display name")

// cleanDisplayName trims the name and refuses what would break a page or a log line.
func cleanDisplayName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxDisplayName || strings.IndexFunc(s, unicode.IsControl) >= 0 || !utf8.ValidString(s) {
		return "", errDisplayName
	}
	return s, nil
}

func (a *Auth) handleListInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := a.store.Invites(r.Context())
	if err != nil {
		a.fail(w, r, "list invites", err)
		return
	}
	out := make([]apiInvite, 0, len(invites)) // [] and not null for no invites
	for _, inv := range invites {
		out = append(out, newAPIInvite(inv))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *Auth) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	var in NewInvite
	if !readJSON(w, r, &in) {
		return
	}
	by, _ := UserFrom(r.Context()) // admin: RequireAdmin has checked
	inv, link, err := a.CreateInvite(r.Context(), by, in)
	switch {
	case errors.Is(err, ErrInvalidInvite):
		writeError(w, http.StatusBadRequest, "invalid_invite")
	case err != nil:
		a.fail(w, r, "create invite", err)
	default:
		writeJSON(w, http.StatusCreated, struct {
			Invite apiInvite `json:"invite"`
			Link   string    `json:"link"`
		}{newAPIInvite(inv), link})
	}
}

func (a *Auth) handleRevokeInvite(w http.ResponseWriter, r *http.Request) {
	switch err := a.store.RevokeInvite(r.Context(), r.PathValue("id")); {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrUsed):
		writeError(w, http.StatusConflict, "invite_used")
	case err != nil:
		a.fail(w, r, "revoke invite", err)
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}
