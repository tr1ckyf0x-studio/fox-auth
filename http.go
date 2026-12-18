package foxauth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// apiPrefix is where every route lives. A service mounts Handler there.
const apiPrefix = "/api/auth"

const maxBodyBytes = 64 << 10

// Handler serves the JSON API under /api/auth/. It wraps itself in Middleware, so mounting it
// inside a service that already uses Middleware is fine.
func (a *Auth) Handler() http.Handler {
	return noStore(a.Middleware(http.HandlerFunc(a.dispatch)))
}

// noStore keeps browsers and proxies from caching anything: every answer is about one person.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// Routes are added in registerRoutes (here and in the files of later features) with one of three
// helpers, which say who may call them. The pattern is the usual "METHOD /path", without the prefix.

// public routes are open to visitors.
func (a *Auth) public(pattern string, h http.HandlerFunc) { a.mux.Handle(prefixed(pattern), h) }

// member routes need a signed-in user.
func (a *Auth) member(pattern string, h http.HandlerFunc) {
	a.mux.Handle(prefixed(pattern), a.RequireUser(h))
}

// admin routes need a signed-in admin.
func (a *Auth) admin(pattern string, h http.HandlerFunc) {
	a.mux.Handle(prefixed(pattern), a.RequireAdmin(h))
}

func prefixed(pattern string) string {
	method, path, _ := strings.Cut(pattern, " ")
	return method + " " + apiPrefix + path
}

func (a *Auth) registerRoutes() {
	a.public("GET /config", a.handleConfig)
	a.member("GET /me", a.handleMe)
	a.public("POST /login", a.handleLogin)
	a.public("POST /logout", a.handleLogout)
	a.registerRegistrationRoutes()
	a.registerInviteRoutes()
	a.registerAccountRoutes()
	a.registerPasskeyRoutes()
	a.registerOIDCRoutes()
	a.registerEmailRoutes()
	a.registerAdminRoutes()
}

// dispatch hands the request to the mux, but answers in JSON where the mux would answer
// in plain text: for a path nobody serves and for a method the path does not take.
func (a *Auth) dispatch(w http.ResponseWriter, r *http.Request) {
	h, pattern := a.mux.Handler(r)
	if pattern != "" {
		// ServeHTTP, not h: only it fills in the wildcards (r.PathValue) for the route.
		a.mux.ServeHTTP(w, r)
		return
	}
	// No route matched; the mux's own handler says whether it is a 404 or a 405.
	var p statusProbe
	p.header = make(http.Header)
	h.ServeHTTP(&p, r)
	if allow := p.header.Get("Allow"); allow != "" {
		w.Header().Set("Allow", allow)
	}
	if p.status == http.StatusMethodNotAllowed {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	writeError(w, http.StatusNotFound, "not_found")
}

// statusProbe records the status and headers of an answer and discards its body.
type statusProbe struct {
	header http.Header
	status int
}

func (p *statusProbe) Header() http.Header         { return p.header }
func (p *statusProbe) Write(b []byte) (int, error) { return len(b), nil }
func (p *statusProbe) WriteHeader(status int)      { p.status = status }

// writeJSON and the 204 answers set no-store themselves, so an answer an outer Middleware
// gives (a refused cross-site request) is not cached either.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// noContent answers 204. Like writeJSON it sets no-store itself.
func noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// fail answers 500 and logs the cause. The cause never reaches the client, and callers
// must keep passwords and hashes out of it.
func (a *Auth) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.logFault(r, what, err)
	writeError(w, http.StatusInternalServerError, "internal")
}

func (a *Auth) logFault(r *http.Request, what string, err error) {
	// A client that went away is not the server's problem and not worth a log line.
	if r.Context().Err() == nil {
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: "+what, "error", err)
	}
}

// readJSON decodes the body into dst. It refuses unknown fields, more than one value and
// bodies over 64 KB; on any of those it has already answered 400 and returns false.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	// The second Decode must find the end: More() alone lets a stray "}" or "]" through.
	if err := dec.Decode(dst); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}

// apiUser is how a user looks to the front end. It is its own type so that the JSON
// contract does not change when User gains a field.
type apiUser struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	Email          string `json:"email"`
	EmailConfirmed bool   `json:"email_confirmed"`
	DisplayName    string `json:"display_name"`
	Role           Role   `json:"role"`
	HasPassword    bool   `json:"has_password"`
	CreatedAt      string `json:"created_at"`
}

func newAPIUser(u User) apiUser {
	return apiUser{
		ID:             u.ID,
		Username:       u.Username,
		Email:          u.Email,
		EmailConfirmed: u.EmailConfirmed,
		DisplayName:    u.DisplayName,
		Role:           u.Role,
		HasPassword:    u.HasPassword,
		CreatedAt:      u.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func (a *Auth) handleConfig(w http.ResponseWriter, r *http.Request) {
	type oidc struct {
		Name string `json:"name"`
	}
	var provider *oidc
	if o := a.cfg.OIDC; o != nil {
		provider = &oidc{Name: o.Name}
	}
	writeJSON(w, http.StatusOK, struct {
		Identifier   Identifier   `json:"identifier"`
		Registration Registration `json:"registration"`
		OIDC         *oidc        `json:"oidc"`
		Email        bool         `json:"email"`
	}{a.cfg.Identifier, a.cfg.Registration, provider, a.cfg.Mailer != nil})
}

func (a *Auth) handleMe(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context()) // member: RequireUser has checked
	writeJSON(w, http.StatusOK, newAPIUser(u))
}

func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Login, Password string }
	if !readJSON(w, r, &req) {
		return
	}

	addrKey := addressKey(a.clientIP(r))
	accountKey := "account:" + a.accountKey(req.Login)
	if !a.takeLoginAttempts(w, addrKey, accountKey) {
		return
	}
	// From here on every way out gives the attempts back or spends them on purpose.
	refund := func() {
		a.byAddress.giveBack(addrKey)
		a.byAccount.giveBack(accountKey)
	}

	user, hash, err := a.userForLogin(r, req.Login)
	if err != nil {
		refund() // a database fault is not the visitor's guess
		a.fail(w, r, "look up user at login", err)
		return
	}
	// Without a user or a password the check still runs, against a hash nobody can match.
	unknown := hash == ""
	if unknown {
		hash = a.dummyHash
	}
	match, outdated, err := a.verify(r.Context(), hash, req.Password)
	if err != nil && r.Context().Err() != nil {
		refund() // the visitor left before the password was checked, so it was no guess
		a.fail(w, r, "check password", err)
		return
	}
	if err != nil {
		// A stored hash we cannot read is a fault of ours, but the visitor learns only that it failed.
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: unreadable password hash", "user", user.ID)
		match = false
	}
	if !match || unknown {
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}

	// The session is bound to the hash that was verified, or to its upgrade. If a reset replaced
	// it meanwhile, the password just checked is the old one and the sign-in fails like any other.
	stored := hash
	if outdated {
		var replaced bool
		if stored, replaced = a.upgradeHash(r, user.ID, hash, req.Password); replaced {
			writeError(w, http.StatusUnauthorized, "invalid_credentials")
			return
		}
	}
	// The new session comes first: if it cannot be made, the person stays signed in as before.
	switch err := a.startPasswordSession(w, r, user.ID, stored); {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	case err != nil:
		refund()
		a.fail(w, r, "start session", err)
		return
	}
	// Signing in again replaces the session this browser had instead of leaving it to expire.
	a.endOldSession(r)
	// A right password was no guess: it must not eat the address's allowance (a shared office
	// address signs many people in) and it clears the account's count.
	a.byAccount.reset(accountKey)
	a.byAddress.giveBack(addrKey)
	writeJSON(w, http.StatusOK, newAPIUser(user))
}

// takeLoginAttempts counts one attempt against the address and one against the account, before
// the password is looked at (see limiter.take). When either refuses it answers 429 and returns
// false. The account key is the login whether or not such an account exists, so a refusal tells
// nothing about it. An account refusal returns the address attempt: one person retrying a locked
// account must not block everybody behind the same address.
func (a *Auth) takeLoginAttempts(w http.ResponseWriter, addrKey, accountKey string) bool {
	ok, retry := a.byAddress.take(addrKey)
	if ok {
		if ok, retry = a.byAccount.take(accountKey); !ok {
			a.byAddress.giveBack(addrKey)
		}
	}
	if !ok {
		tooManyAttempts(w, retry)
	}
	return ok
}

// endCurrentSession deletes the session the request came with, if there is one.
func (a *Auth) endCurrentSession(r *http.Request) error {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		return nil
	}
	u, _ := UserFrom(r.Context())
	if err := a.store.DeleteSession(r.Context(), u.ID, sess.ID); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// endOldSession is endCurrentSession after a new session has begun. The person is signed in
// already, so a failure is only logged, and the old session is left to expire.
func (a *Auth) endOldSession(r *http.Request) {
	if err := a.endCurrentSession(r); err != nil {
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: end old session", "error", err)
	}
}

// accountKey is the login in the shape the account would be stored in. A login that cannot be
// an account at all is kept as typed (shortened), so the limit still applies to it.
func (a *Auth) accountKey(login string) string {
	if norm, err := a.normalizeLogin(login); err == nil {
		return norm
	}
	login = strings.ToLower(strings.TrimSpace(login))
	return "invalid:" + login[:min(len(login), 128)]
}

// normalizeLogin applies the rule of the configured identifier: a username only, or an email only.
func (a *Auth) normalizeLogin(login string) (string, error) {
	if a.cfg.Identifier == ByEmail {
		return normalizeEmail(login)
	}
	return normalizeUsername(login)
}

// userForLogin finds the account for a login and its password hash. A login that matches no
// account gives an empty hash and no error; so does an account without a password.
func (a *Auth) userForLogin(r *http.Request, login string) (User, string, error) {
	norm, err := a.normalizeLogin(login)
	if err != nil {
		return User{}, "", nil
	}
	find := a.store.UserByUsername
	if a.cfg.Identifier == ByEmail {
		find = a.store.UserByEmail
	}
	user, err := find(r.Context(), norm)
	if errors.Is(err, ErrNotFound) {
		return User{}, "", nil
	}
	if err != nil {
		return User{}, "", err
	}
	hash, err := a.store.PasswordHash(r.Context(), user.ID)
	if errors.Is(err, ErrNotFound) { // deleted just now
		return User{}, "", nil
	}
	return user, hash, err
}

// upgradeHash stores the password under today's parameters, but only while the stored hash is
// still old: a password changed in the meantime wins, and then replaced is true. Otherwise it
// returns the hash that is stored now. The sign-in has succeeded whatever else happens here, so
// other failures are only logged and leave the old hash in place.
func (a *Auth) upgradeHash(r *http.Request, userID, old, password string) (current string, replaced bool) {
	hash, err := a.hash(r.Context(), password)
	if err == nil {
		err = a.store.ReplacePasswordHash(r.Context(), userID, old, hash)
	}
	switch {
	case err == nil:
		return hash, false
	case errors.Is(err, ErrNotFound):
		return "", true
	}
	a.cfg.Logger.ErrorContext(r.Context(), "foxauth: upgrade password hash", "user", userID, "error", err)
	return old, false
}

func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := a.endCurrentSession(r); err != nil {
		a.fail(w, r, "end session", err)
		return
	}
	// Cleared even for a visitor: a stale cookie has no use.
	a.clearCookie(w)
	noContent(w)
}

func (a *Auth) clearCookie(w http.ResponseWriter) { a.setCookie(w, a.cookieName(), "", -1) }
