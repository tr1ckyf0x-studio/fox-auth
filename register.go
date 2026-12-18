package foxauth

import (
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxNameLength = 100 // of a display name and of a passkey name, in characters

func (a *Auth) registerRegistrationRoutes() {
	a.public("POST /register", a.handleRegister)
}

func (a *Auth) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token, Username, Email, Password string
		DisplayName                      string `json:"display_name"`
	}
	if !readJSON(w, r, &req) {
		return
	}

	key := addressKey(a.clientIP(r))
	if !a.takeInviteAttempt(w, key) {
		return
	}
	// A fault of ours is no guess at a token, so it gives the attempt back, as sign-in does.
	fail := func(what string, err error) {
		a.byInvite.giveBack(key)
		a.fail(w, r, what, err)
	}

	invite := inviteHash(req.Token)
	inv, err := a.inviteByHash(r.Context(), invite)
	if err != nil {
		fail("look up invite", err)
		return
	}
	if status, code := a.modeRefusal(invite, inv); code != "" {
		writeError(w, status, code)
		return
	}
	nu, ok := a.newRegistrant(w, req.Username, req.Email, req.DisplayName, req.Password)
	if !ok {
		return
	}

	if invite != nil {
		usable, err := a.usable(r.Context(), inv)
		if err != nil {
			fail("check invite", err)
			return
		}
		if !usable {
			writeError(w, http.StatusNotFound, "invite_invalid")
			return
		}
	}

	// Only now the slow hash: a request that was going to fail anyway must not cost 64 MiB and
	// a hash slot. It is outside the transaction, which would hold the write lock meanwhile.
	hash, err := a.hash(req.Password)
	if err != nil {
		fail("hash password", err)
		return
	}
	nu.PasswordHash = hash

	// Where the address is the login name and letters can be sent, there is no account before the
	// address is confirmed, invited or not: an unconfirmed one might be somebody else's login.
	// The attempt stays counted, also with a good invite: that is not spent yet, so one invite
	// would do to send letters to any number of strangers.
	if a.cfg.Identifier == ByEmail && a.cfg.Mailer != nil {
		if err := a.askToConfirmRegistration(r.Context(), nu, invite); err != nil {
			fail("put registration aside", err)
			return
		}
		writeStatus(w, http.StatusAccepted, "confirm_email")
		return
	}

	// Where the username is the login, the account can do without its address until that is confirmed.
	toConfirm := ""
	if a.cfg.Mailer != nil {
		toConfirm, nu.Email = nu.Email, ""
	}
	nu.ID, nu.CreatedAt, nu.Role = newID(), a.cfg.Now(), RoleUser

	user, err := a.store.Register(r.Context(), nu, invite)
	switch {
	case errors.Is(err, ErrOnRegister): // the service's own error, whatever it wraps: first
		fail("register", err)
		return
	case errors.Is(err, ErrUsernameTaken):
		writeError(w, http.StatusConflict, "username_taken")
		return
	case errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, "email_taken")
		return
	case errors.Is(err, ErrUsed): // spent, expired or revoked since the look
		writeError(w, http.StatusNotFound, "invite_invalid")
		return
	case err != nil:
		fail("register", err)
		return
	}

	// As at sign-in: the new session first, then the old one goes.
	if err := a.startSession(w, r, user.ID); err != nil {
		fail("start session after registration", err)
		return
	}
	if err := a.endCurrentSession(r); err != nil {
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: end old session", "error", err)
	}
	if toConfirm != "" {
		// The account exists whatever happens here, and the person can ask for the letter again.
		if err := a.askToConfirm(r.Context(), user.ID, hash, toConfirm); err != nil {
			a.cfg.Logger.ErrorContext(r.Context(), "foxauth: confirm email after registration", "user", user.ID, "error", err)
		}
	}
	// An invite that has just been spent was no guess. Without one the attempt stays counted:
	// nothing else would stop one visitor from making accounts without end.
	if invite != nil {
		a.byInvite.giveBack(key)
	}
	writeJSON(w, http.StatusCreated, newAPIUser(user))
}

// modeRefusal says why the registration mode does not let this visitor register, as a status
// and a code, or "" when it does. hash is of the token the visitor brought, nil if none, and inv
// the invite it names, nil if there is no such. In Closed mode only a setup link gets in; any
// other token, known or not, is told the same thing.
func (a *Auth) modeRefusal(hash []byte, inv *Invite) (status int, code string) {
	switch a.cfg.Registration {
	case InviteOnly:
		if hash == nil {
			return http.StatusForbidden, "invite_required"
		}
	case Closed:
		if inv == nil || !inv.Setup {
			return http.StatusForbidden, "registration_closed"
		}
	}
	return 0, ""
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
		// An email is optional here.
		if email != "" {
			if u.Email, err = normalizeEmail(email); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_email")
				return NewUser{}, false
			}
		}
	}
	if !policyOK(w, password) {
		return NewUser{}, false
	}
	if u.DisplayName, err = cleanName(displayName); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_display_name")
		return NewUser{}, false
	}
	return NewUser{User: u}, true
}

var errInvalidName = errors.New("foxauth: invalid name")

// cleanName trims a name a person chose and refuses what would break a page or a log line.
func cleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxNameLength || strings.IndexFunc(s, unicode.IsControl) >= 0 || !utf8.ValidString(s) {
		return "", errInvalidName
	}
	return s, nil
}

// policyOK checks the password rules. When the password breaks them it has answered 400.
func policyOK(w http.ResponseWriter, password string) bool {
	switch checkPolicy(password) {
	case ErrPasswordTooShort:
		writeError(w, http.StatusBadRequest, "password_too_short")
		return false
	case ErrPasswordTooLong:
		writeError(w, http.StatusBadRequest, "password_too_long")
		return false
	}
	return true
}
