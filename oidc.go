package foxauth

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const maxReturnLength = 2048 // of the return path, in bytes

// Codes of a failed sign-in through the provider, in the "error" of the login page's address.
// Two more, email_taken and invite_invalid, mean the same as everywhere else in the API, and so do
// registration_closed, too_many_attempts and internal.
const (
	oidcNoAccess            = "no_access"            // the provider knows the person, the service does not let them in
	oidcExpired             = "ceremony_expired"     // not begun in this browser, begun too long ago, or finished already
	oidcDenied              = "provider_denied"      // the provider sent an error, such as a refusal by the person
	oidcProviderError       = "provider_error"       // the provider's answer is not good
	oidcProviderUnavailable = "provider_unavailable" // the provider cannot be found
)

// oidcRefusal is why a sign-in through the provider failed, as opposed to a fault of ours: a code
// for the login page and a reason for the log, which must hold no token, code or claim.
type oidcRefusal struct{ code, reason string }

func (e *oidcRefusal) Error() string { return e.code + ": " + e.reason }

func (a *Auth) registerOIDCRoutes() {
	if a.oidc == nil {
		return // so every route is the usual 404
	}
	a.public("GET /oidc/start", a.handleStartOIDC)
	a.public("POST /oidc/start", a.handleStartOIDCWithInvite)
	a.public("GET /oidc/callback", a.handleOIDCCallback)
}

// oidcCeremony is what the service remembers while the person is at the provider.
type oidcCeremony struct {
	State      string `json:"state"`    // comes back in the callback's address
	Nonce      string `json:"nonce"`    // comes back in the ID token
	Verifier   string `json:"verifier"` // the PKCE secret, for the exchange of the code
	Return     string `json:"return"`   // where to go after the sign-in
	InviteHash []byte `json:"invite_hash,omitempty"`
}

// handleStartOIDC is a plain link on the sign-in page, so a person is answered with redirects only.
func (a *Auth) handleStartOIDC(w http.ResponseWriter, r *http.Request) {
	// An image or a script of another page is no person, and must not use up the visitor's limit.
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if ok, _ := a.byOIDCStart.take(addressKey(a.clientIP(r))); !ok {
		a.redirectToLogin(w, r, "too_many_attempts")
		return
	}
	authURL, err := a.beginOIDC(w, r, r.URL.Query().Get("return"), nil)
	if err != nil {
		a.redirectToLogin(w, r, a.oidcErrorCode(r, err))
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

// handleStartOIDCWithInvite takes the invite's token in the body, which keeps it out of addresses
// and logs. The front end then goes to the address in the answer. Whether the invite is good is
// decided at the end: somebody who has an account already does not need it.
func (a *Auth) handleStartOIDCWithInvite(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token, Return string }
	if !readJSON(w, r, &req) {
		return
	}
	if ok, retry := a.byOIDCStart.take(addressKey(a.clientIP(r))); !ok {
		tooManyAttempts(w, retry)
		return
	}
	authURL, err := a.beginOIDC(w, r, req.Return, inviteHash(req.Token))
	if err != nil {
		status, code := http.StatusInternalServerError, a.oidcErrorCode(r, err)
		if code == oidcProviderUnavailable {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, code)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
}

// beginOIDC stores a new ceremony and returns the address at the provider that begins it.
func (a *Auth) beginOIDC(w http.ResponseWriter, r *http.Request, returnTo string, invite []byte) (authURL string, err error) {
	provider, err := a.discoverProvider(r)
	if err != nil {
		return "", err
	}
	// Anybody can leave ceremonies behind here, so the sweep must not wait for a sign-in.
	a.sweepExpired(r.Context(), a.cfg.Now())
	c := oidcCeremony{
		State: newSecret(), Nonce: newSecret(), Verifier: oauth2.GenerateVerifier(),
		Return: a.returnPath(returnTo), InviteHash: invite,
	}
	if err := a.saveCeremony(w, r, a.oidcCookieName(), tokenOIDC, "", c); err != nil {
		return "", err
	}
	return provider.oauth.AuthCodeURL(c.State, oidc.Nonce(c.Nonce), oauth2.S256ChallengeOption(c.Verifier)), nil
}

func (a *Auth) discoverProvider(r *http.Request) (*oidcProvider, error) {
	provider, err := a.oidc.discover(r.Context())
	if err != nil {
		// No token, code or claim exists yet. A proxy's error page may be long, though.
		return nil, &oidcRefusal{oidcProviderUnavailable, fmt.Sprintf("discovery: %.300s", err.Error())}
	}
	return provider, nil
}

// returnPath keeps a path within the service and turns everything else into Links.AfterLogin, or a
// link to our sign-in could send people to somebody else's site. Browsers read "//host" as
// another site, take "\" for "/" and drop control characters such as a tab.
func (a *Auth) returnPath(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || len(s) > maxReturnLength ||
		strings.Contains(s, `\`) || strings.ContainsFunc(s, unicode.IsControl) {
		return a.cfg.Links.AfterLogin
	}
	return s
}

// handleOIDCCallback is where the provider sends the browser back to. A person is looking at it,
// so every answer is a redirect.
//
// It counts against no limit. Any page can make a visitor's browser come here, and a count would let
// that page use up the visitor's sign-ins. There is nothing to guess either: the secrets have 256 bits,
// and only a ceremony that byOIDCStart let through reaches the provider.
func (a *Auth) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	var begun oidcCeremony
	_, err := a.takeCeremony(w, r, a.oidcCookieName(), tokenOIDC, &begun)
	switch {
	case errors.Is(err, ErrUsed):
		err = &oidcRefusal{oidcExpired, "no sign-in is under way in this browser"}
	case err == nil:
		err = a.finishOIDC(w, r, begun)
	}
	if err != nil {
		a.redirectToLogin(w, r, a.oidcErrorCode(r, err))
		return
	}
	http.Redirect(w, r, begun.Return, http.StatusFound)
}

// finishOIDC checks what the provider sent and signs the person in. An error that is not an
// oidcRefusal is a fault of ours.
func (a *Auth) finishOIDC(w http.ResponseWriter, r *http.Request, begun oidcCeremony) error {
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(begun.State)) != 1 {
		return &oidcRefusal{oidcExpired, "the state is of another sign-in"}
	}
	if reason := q.Get("error"); reason != "" {
		return &oidcRefusal{oidcDenied, fmt.Sprintf("the provider sent %.64q", reason)}
	}
	provider, err := a.discoverProvider(r)
	if err != nil {
		return err
	}
	id, err := a.oidc.identify(r.Context(), provider, q.Get("code"), begun)
	if err != nil {
		return err
	}
	// At every sign-in, so that somebody taken out of the group is out here too.
	if !a.oidc.admits(id) {
		return a.refuseOIDC(w, r, id)
	}
	userID, err := a.oidcUser(r.Context(), id, begun.InviteHash)
	if err != nil {
		return err
	}
	// As at sign-in by password: the new session first, then the old one goes.
	switch err := a.startOIDCSession(w, r, userID, a.oidc.cfg.Issuer, id.subject); {
	case errors.Is(err, ErrNotFound):
		return &oidcRefusal{oidcNoAccess, "the account was deleted during the sign-in"}
	case err != nil:
		return fmt.Errorf("start session: %w", err)
	}
	a.endOldSession(r)
	return nil
}

// oidcErrorCode logs why a sign-in failed and returns the code for the visitor. What the provider
// does wrong is for the operator to see, what a visitor does is not worth more than a debug line.
func (a *Auth) oidcErrorCode(r *http.Request, err error) string {
	const what = "sign-in through the provider"
	refusal, ok := errors.AsType[*oidcRefusal](err)
	if !ok {
		a.logFault(r, what, err)
		return "internal"
	}
	switch refusal.code {
	case oidcProviderError, oidcProviderUnavailable:
		if r.Context().Err() == nil { // a visitor who went away is not the provider's fault
			a.cfg.Logger.WarnContext(r.Context(), "foxauth: "+what+" failed", "error", refusal.Error())
		}
	default:
		a.logRefusal(r.Context(), what, refusal)
	}
	return refusal.code
}

func (a *Auth) redirectToLogin(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, a.cfg.Links.Login+"?error="+code, http.StatusFound)
}
