package foxauth

import (
	"context"
	"errors"
	"net/http"
	"time"
)

func (a *Auth) registerAccountRoutes() {
	a.member("GET /sessions", a.handleSessions)
	a.member("DELETE /sessions/{id}", a.handleEndSession)
	a.member("POST /sessions/revoke-others", a.handleRevokeOthers)
	a.member("POST /password", a.handleChangePassword)
	a.public("POST /password/reset", a.handleResetPassword)
}

// apiSession is how a session looks to the front end.
type apiSession struct {
	ID        string `json:"id"`
	UserAgent string `json:"user_agent"`
	CreatedAt string `json:"created_at"`
	LastSeen  string `json:"last_seen"`
	ExpiresAt string `json:"expires_at"`
	Current   bool   `json:"current"`
}

func (a *Auth) handleSessions(w http.ResponseWriter, r *http.Request) {
	user, _ := UserFrom(r.Context()) // member: RequireUser has checked
	current, _ := sessionFrom(r.Context())
	sessions, err := a.store.Sessions(r.Context(), user.ID)
	if err != nil {
		a.fail(w, r, "list sessions", err)
		return
	}
	now := a.cfg.Now()
	out := make([]apiSession, 0, len(sessions)) // [] and not null for none
	for _, s := range sessions {
		end := a.sessionEnd(s)
		if !now.Before(end) { // expired, and only waiting for the sweep
			continue
		}
		out = append(out, apiSession{
			ID: s.ID, UserAgent: s.UserAgent, Current: s.ID == current.ID,
			CreatedAt: s.CreatedAt.UTC().Format(time.RFC3339),
			LastSeen:  s.LastSeen.UTC().Format(time.RFC3339),
			ExpiresAt: end.UTC().Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *Auth) handleEndSession(w http.ResponseWriter, r *http.Request) {
	user, _ := UserFrom(r.Context())
	current, _ := sessionFrom(r.Context())
	id := r.PathValue("id")
	// DeleteSession only touches the user's own sessions, so another person's id is just unknown.
	switch err := a.store.DeleteSession(r.Context(), user.ID, id); {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
		return
	case err != nil:
		a.fail(w, r, "end session", err)
		return
	}
	if id == current.ID {
		a.clearCookie(w)
	}
	noContent(w)
}

func (a *Auth) handleRevokeOthers(w http.ResponseWriter, r *http.Request) {
	user, _ := UserFrom(r.Context())
	current, _ := sessionFrom(r.Context())
	if err := a.store.DeleteSessionsExcept(r.Context(), user.ID, current.ID); err != nil {
		a.fail(w, r, "end other sessions", err)
		return
	}
	noContent(w)
}

// attemptKey is the key of the user's attempt count: what they type to sign in. An account may
// have no login, such as one that lost an unconfirmed address to its owner. It counts under its
// id then, apart from everybody who submits an empty sign-in form.
func (a *Auth) attemptKey(u User) string {
	login := u.Username
	if a.cfg.Identifier == ByEmail {
		login = u.Email
	}
	if login == "" {
		return "user:" + u.ID
	}
	return "account:" + a.accountKey(login)
}

// checkOwnPassword checks the password of the signed-in user before a change that a session alone
// must not allow. It returns the hash that matched, so the change can be made conditional on it.
// When it returns false it has answered.
func (a *Auth) checkOwnPassword(w http.ResponseWriter, r *http.Request, user User, password string) (hash string, ok bool) {
	hash, err := a.store.PasswordHash(r.Context(), user.ID)
	switch {
	case errors.Is(err, ErrNotFound): // deleted just now
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	case err != nil:
		a.fail(w, r, "read password hash", err)
		return "", false
	case hash == "":
		writeError(w, http.StatusConflict, "no_password")
		return "", false
	}

	// The same count as at sign-in: a stolen session must not make guessing the password easier.
	key := a.attemptKey(user)
	if ok, retry := a.byAccount.take(key); !ok {
		tooManyAttempts(w, retry)
		return "", false
	}
	match, _, err := a.verify(r.Context(), hash, password)
	if err != nil {
		a.byAccount.giveBack(key) // an unreadable hash is a fault of ours, and who left the queue has not guessed
		a.fail(w, r, "check current password", err)
		return "", false
	}
	if !match {
		writeError(w, http.StatusForbidden, "wrong_password")
		return "", false
	}
	a.byAccount.reset(key)
	return hash, true
}

func (a *Auth) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Current, New string }
	if !readJSON(w, r, &req) {
		return
	}
	// A new password the rules refuse says nothing about the current one, so it costs no attempt.
	if !policyOK(w, req.New) {
		return
	}
	user, _ := UserFrom(r.Context())
	current, _ := sessionFrom(r.Context())

	hash, ok := a.checkOwnPassword(w, r, user, req.Current)
	if !ok {
		return
	}
	newHash, err := a.hash(r.Context(), req.New)
	if err != nil {
		a.fail(w, r, "hash password", err)
		return
	}
	// Conditional on the hash that was checked: a reset that finished meanwhile is not undone.
	switch err := a.store.ChangePassword(r.Context(), user.ID, hash, newHash, current.ID); {
	case errors.Is(err, ErrNotFound): // reset since, or the account is gone
		writeError(w, http.StatusForbidden, "wrong_password")
	case err != nil:
		a.fail(w, r, "change password", err)
	default:
		noContent(w)
	}
}

// ResetLink makes a link with which the person can choose a new password, valid for
// Config.ResetTTL. It is shown to whoever asks (an admin, or the service after a request by
// email) and carries the secret in the fragment. A newer link replaces the older one.
// Using it also signs the account out everywhere and removes its passkeys.
// An account without a password gets ErrNoPassword: it signs in somewhere else, and a reset
// here would be a way around that provider's second factor.
func (a *Auth) ResetLink(ctx context.Context, userID string) (string, error) {
	hash, err := a.store.PasswordHash(ctx, userID)
	if err != nil { // ErrNotFound for an unknown account
		return "", err
	}
	if hash == "" {
		return "", ErrNoPassword
	}
	secret := newSecret()
	expires := a.cfg.Now().Add(a.cfg.ResetTTL)
	if err := a.store.CreateToken(ctx, tokenReset, hashSecret(secret), userID, nil, expires); err != nil {
		return "", err
	}
	return fragmentLink(a.cfg.PublicURL, a.cfg.Links.Reset, secret), nil
}

func (a *Auth) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token, New string }
	if !readJSON(w, r, &req) {
		return
	}
	key := addressKey(a.clientIP(r))
	if ok, retry := a.byReset.take(key); !ok {
		tooManyAttempts(w, retry)
		return
	}
	// Everything that can fail without touching the token comes first, so a typo or a fault of
	// ours does not burn the link the person was sent. None of it is a guess at a token.
	if !policyOK(w, req.New) {
		a.byReset.giveBack(key)
		return
	}
	hash, err := a.hash(r.Context(), req.New)
	if err != nil {
		a.byReset.giveBack(key)
		a.fail(w, r, "hash password", err)
		return
	}

	userID, _, err := a.store.TakeToken(r.Context(), tokenReset, hashSecret(req.Token), a.cfg.Now())
	if errors.Is(err, ErrUsed) {
		writeError(w, http.StatusNotFound, "link_invalid")
		return
	}
	if err != nil {
		a.byReset.giveBack(key)
		a.fail(w, r, "take reset token", err)
		return
	}
	a.byReset.giveBack(key) // a good token was no guess

	// An empty keepSessionID: whoever had the old password is signed out everywhere. An empty
	// oldHash makes it a reset, which removes the passkeys too.
	switch err := a.store.ChangePassword(r.Context(), userID, "", hash, ""); {
	case errors.Is(err, ErrNotFound): // deleted since the link was made
		writeError(w, http.StatusNotFound, "link_invalid")
	case err != nil:
		a.fail(w, r, "reset password", err)
	default:
		a.clearAttempts(r.Context(), userID)
		noContent(w)
	}
}

// clearAttempts forgets the failed sign-ins of an account, so that a person who has just chosen a
// new password, perhaps after locking themselves out, can use it at once. The reset has
// succeeded either way, so a failed lookup only means the count stays.
func (a *Auth) clearAttempts(ctx context.Context, userID string) {
	user, err := a.store.UserByID(ctx, userID)
	if err != nil {
		a.cfg.Logger.ErrorContext(ctx, "foxauth: find user to clear attempts", "user", userID, "error", err)
		return
	}
	a.byAccount.reset(a.attemptKey(user))
}
