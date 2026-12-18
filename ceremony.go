package foxauth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// A ceremony is a sign-in or a registration that takes two requests with something in between: the
// browser's passkey dialog or the page of an OIDC provider. What the service must remember
// meanwhile is the data of a one-time token, whose secret the browser holds in a cookie.

// ceremonyTTL is how long a person has for what is in between.
const ceremonyTTL = 10 * time.Minute

// The cookies' names are the session cookie's with a suffix, so the same rules apply to all. Each kind of
// ceremony has its own: a sign-in page may begin one whenever it is opened, and in another tab that
// must not end a registration.
func (a *Auth) passkeyLoginCookieName() string    { return a.cookieName() + "-passkey-login" }
func (a *Auth) passkeyRegisterCookieName() string { return a.cookieName() + "-passkey-register" }
func (a *Auth) oidcCookieName() string            { return a.cookieName() + "-oidc" }

// saveCeremony stores state, as JSON, under a new token of the given kind. userID is empty for a
// sign-in, which belongs to nobody yet.
func (a *Auth) saveCeremony(w http.ResponseWriter, r *http.Request, cookie, kind, userID string, state any) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	secret := newSecret()
	if err := a.store.CreateToken(r.Context(), kind, hashSecret(secret), userID, data, a.cfg.Now().Add(ceremonyTTL)); err != nil {
		return err
	}
	a.setCookie(w, cookie, secret, int(ceremonyTTL/time.Second))
	return nil
}

// takeCeremony spends the ceremony this browser has begun and reads it into state, whatever
// becomes of it afterwards: a ceremony that could be finished twice would let a recorded answer be
// used again. ErrUsed means there is none, or no longer.
func (a *Auth) takeCeremony(w http.ResponseWriter, r *http.Request, cookie, kind string, state any) (userID string, err error) {
	c, err := r.Cookie(cookie)
	if err != nil {
		return "", ErrUsed
	}
	a.setCookie(w, cookie, "", -1)
	userID, data, err := a.store.TakeToken(r.Context(), kind, hashSecret(c.Value), a.cfg.Now())
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(data, state); err != nil {
		return "", fmt.Errorf("foxauth: read %s ceremony: %w", kind, err)
	}
	return userID, nil
}
