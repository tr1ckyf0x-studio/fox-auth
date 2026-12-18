package foxauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Session is one signed-in browser.
type Session struct {
	ID, UserAgent                  string
	CreatedAt, LastSeen, ExpiresAt time.Time
	Current                        bool // set when listing, for the session making the request
}

const (
	// The cookie deliberately outlives the session: a front end that renders on its own server
	// drops renewed cookies, so the server, not the cookie, decides when a session ends. The
	// cookie is set only at sign-in, so 400 days (the longest a browser keeps one) after it
	// is the upper limit of any session, however long SessionTTL and the sliding make it.
	cookieMaxAge = 400 * 24 * time.Hour
	// Using a session writes to the database at most this often (less for a short SessionTTL, see touchInterval).
	touchEvery = 24 * time.Hour
	// Expired sessions are deleted at most this often, when someone signs in.
	sweepEvery = time.Hour

	maxUserAgent = 256
)

// checked is what Middleware has found out about a request. There is one in a context, of the innermost
// Middleware, and it counts only for the Auth that made it: a process may serve several sites, and a
// user of one is nobody on another.
type checked struct {
	by       *Auth
	signedIn bool // the rest is empty if not
	user     User
	session  Session
}

type checkedKey struct{}

func checkedFrom(ctx context.Context) checked {
	c, _ := ctx.Value(checkedKey{}).(checked)
	return c
}

// sessionFrom returns the session the request came with, marked Current.
func sessionFrom(ctx context.Context) (Session, bool) {
	c := checkedFrom(ctx)
	return c.session, c.signedIn
}

// userFrom is UserFrom for the gates, which must not take another Auth's word.
func (a *Auth) userFrom(ctx context.Context) (User, bool) {
	c := checkedFrom(ctx)
	return c.user, c.signedIn && c.by == a
}

// touchInterval is how old LastSeen must be before a request extends the session: a day,
// or half of a short SessionTTL, so that a session used regularly never dies before its
// first extension.
func (a *Auth) touchInterval() time.Duration { return min(touchEvery, a.cfg.SessionTTL/2) }

// UserFrom returns the user the request was made by, if Middleware found one. If a request has been
// through the Middleware of several Auths, the last one's word counts.
func UserFrom(ctx context.Context) (User, bool) {
	c := checkedFrom(ctx)
	return c.user, c.signedIn
}

// cookieName: the __Host- prefix makes browsers refuse a cookie that was set from
// a subdomain or without Secure, but it requires HTTPS, so plain-HTTP localhost goes without.
func (a *Auth) cookieName() string {
	if a.secureCookie() {
		return "__Host-foxauth"
	}
	return "foxauth"
}

func (a *Auth) secureCookie() bool { return strings.HasPrefix(a.cfg.PublicURL, "https://") }

// setCookie sets a cookie that scripts cannot read. maxAge is in seconds; -1 deletes the cookie.
func (a *Auth) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   a.secureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
}

// Middleware puts the signed-in user, if there is one, into the request context.
// A missing, malformed or expired cookie is simply a visitor. It also refuses
// cross-site requests that change something, so wrap every route with it.
// Handler wraps itself in it, so a request that has been through it once passes untouched:
// a service may wrap everything and still mount the handler.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if checkedFrom(r.Context()).by == a {
			next.ServeHTTP(w, r)
			return
		}
		if err := a.csrf.Check(r); err != nil {
			writeError(w, http.StatusForbidden, "cross_site")
			return
		}
		sess, user, ok, err := a.fromCookie(r)
		if err != nil {
			// Neither "signed in" nor "a visitor" is a safe guess when the store is down.
			// A client that went away is not the store's fault and not worth a log line.
			if !errors.Is(err, context.Canceled) {
				a.cfg.Logger.ErrorContext(r.Context(), "foxauth: load session", "error", err)
			}
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		ctx := context.WithValue(r.Context(), checkedKey{}, checked{by: a, signedIn: ok, user: user, session: sess})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// sessionEnd is when s ends if it is not used again. That is ExpiresAt, or earlier if SessionTTL has been made
// shorter since: it applies to the sessions that are open already.
func (a *Auth) sessionEnd(s Session) time.Time {
	if end := s.LastSeen.Add(a.cfg.SessionTTL); end.Before(s.ExpiresAt) {
		return end
	}
	return s.ExpiresAt
}

// fromCookie loads the user with the session on every request, so a deleted account
// or a changed role takes effect at once.
func (a *Auth) fromCookie(r *http.Request) (Session, User, bool, error) {
	c, err := r.Cookie(a.cookieName())
	if err != nil || c.Value == "" {
		return Session{}, User{}, false, nil
	}
	sess, user, err := a.store.SessionUser(r.Context(), hashSecret(c.Value))
	if errors.Is(err, ErrNotFound) {
		return Session{}, User{}, false, nil
	}
	if err != nil {
		return Session{}, User{}, false, err
	}

	now := a.cfg.Now()
	if !now.Before(a.sessionEnd(sess)) {
		return Session{}, User{}, false, nil
	}
	if now.Sub(sess.LastSeen) >= a.touchInterval() {
		// The session is valid either way, so a failed write is only worth a log line.
		if err := a.store.TouchSession(r.Context(), sess.ID, now, now.Add(a.cfg.SessionTTL)); err != nil {
			a.cfg.Logger.ErrorContext(r.Context(), "foxauth: touch session", "error", err)
		}
	}
	sess.Current = true
	return sess, user, true, nil
}

// RequireUser answers 401 unless a user is signed in. Use it inside the Middleware of the same Auth.
func (a *Auth) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.userFrom(r.Context()); !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAdmin answers 401 to visitors and 403 to users who are not admins.
func (a *Auth) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.userFrom(r.Context())
		switch {
		case !ok:
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case u.Role != RoleAdmin:
			writeError(w, http.StatusForbidden, "forbidden")
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// startSession signs userID in: it always makes a new token, never reusing one that came
// with the request, so a token planted in the browser beforehand is worthless.
func (a *Auth) startSession(w http.ResponseWriter, r *http.Request, userID string) error {
	return a.openSession(w, r, func(s Session, tokenHash []byte) error {
		return a.store.CreateSession(r.Context(), userID, s, tokenHash)
	})
}

// startPasswordSession signs userID in after a password check. The session exists only while
// passwordHash, the hash that was verified, is still stored: a reset that finished in between
// must not leave the old password a live session. Otherwise the error is ErrNotFound.
func (a *Auth) startPasswordSession(w http.ResponseWriter, r *http.Request, userID, passwordHash string) error {
	return a.openSession(w, r, func(s Session, tokenHash []byte) error {
		return a.store.CreatePasswordSession(r.Context(), userID, s, tokenHash, passwordHash)
	})
}

// startPasskeySession signs userID in after a passkey check. The session exists only if the user
// still has that passkey: one deleted in between, perhaps by a reset, must not leave a live
// session. Otherwise the error is ErrNotFound.
func (a *Auth) startPasskeySession(w http.ResponseWriter, r *http.Request, userID, passkeyID string) error {
	return a.openSession(w, r, func(s Session, tokenHash []byte) error {
		return a.store.CreatePasskeySession(r.Context(), userID, s, tokenHash, passkeyID)
	})
}

// startOIDCSession signs userID in after the provider has vouched for the person. The session
// exists only if the account still has that identity: one deleted in between must not leave a live
// session. Otherwise the error is ErrNotFound.
func (a *Auth) startOIDCSession(w http.ResponseWriter, r *http.Request, userID, issuer, subject string) error {
	return a.openSession(w, r, func(s Session, tokenHash []byte) error {
		return a.store.CreateIdentitySession(r.Context(), userID, s, tokenHash, issuer, subject)
	})
}

// openSession makes the session and its token, stores it with create and sets the cookie.
func (a *Auth) openSession(w http.ResponseWriter, r *http.Request, create func(Session, []byte) error) error {
	now := a.cfg.Now()
	a.sweepExpired(r.Context(), now)

	token := newSecret()
	sess := Session{
		ID:        newID(),
		UserAgent: truncateUserAgent(r.UserAgent()),
		CreatedAt: now,
		LastSeen:  now,
		ExpiresAt: now.Add(a.cfg.SessionTTL),
	}
	if err := create(sess, hashSecret(token)); err != nil {
		return err
	}
	a.setCookie(w, a.cookieName(), token, int(cookieMaxAge/time.Second))
	return nil
}

// sweepExpired deletes expired sessions and tokens at most once an hour. It runs when someone signs in
// or begins to, so there is no background goroutine to stop; a failure is logged and never blocks the sign-in.
func (a *Auth) sweepExpired(ctx context.Context, now time.Time) {
	a.sweepMu.Lock()
	due := now.Sub(a.lastSweep) >= sweepEvery
	if due {
		a.lastSweep = now
	}
	a.sweepMu.Unlock()
	if !due {
		return
	}
	if err := a.store.DeleteExpired(ctx, now); err != nil {
		a.cfg.Logger.ErrorContext(ctx, "foxauth: delete expired sessions and tokens", "error", err)
	}
}

func truncateUserAgent(s string) string {
	if len(s) > maxUserAgent {
		s = s[:maxUserAgent]
	}
	return strings.ToValidUTF8(s, "") // the cut may have split a character
}
