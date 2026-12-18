package foxauth

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// MaxPasskeys is how many passkeys one account may have.
const MaxPasskeys = 20

// ceremonyTTL is how long a person has to answer their browser's passkey dialog.
const ceremonyTTL = 10 * time.Minute

const defaultPasskeyName = "Passkey"

// Passkey is a way to sign in without a password. ID is the library's own: the id the
// authenticator gave the credential is not shown to anybody.
type Passkey struct {
	ID, Name            string
	CreatedAt, LastUsed time.Time // LastUsed is the zero time before the first sign-in
}

// StoredPasskey is a passkey with what is needed to check a sign-in by it. It holds no secret:
// the private key never leaves the authenticator.
type StoredPasskey struct {
	Passkey
	CredentialID []byte // chosen by the authenticator, unique among all accounts
	Credential   []byte // JSON of the webauthn library's Credential
}

// newWebAuthn binds passkeys to the host of PublicURL. A passkey works for that host only, so a
// service that moves to another one loses them all.
func newWebAuthn(cfg Config) (*webauthn.WebAuthn, error) {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	// Enforce stays false: the library would compare with the real clock. The token that holds
	// the ceremony expires by Config.Now instead.
	timeout := webauthn.TimeoutConfig{Timeout: ceremonyTTL}
	return webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: cmp.Or(cfg.SiteName, u.Hostname()),
		RPOrigins:     []string{cfg.PublicURL},
		// Which make of authenticator it is does not matter here, so the browser need not ask
		// the person whether it may tell.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// Sign-in asks for no name, so the passkey itself must know whose it is.
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(), // the same for older browsers
			// A fingerprint, a face or a PIN: the passkey stands in for the password, so having
			// the device must not be enough.
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
		// We request no extensions and read none, and refusing one that a browser reports anyway
		// would fail a registration whose passkey is already on the device.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
}

func (a *Auth) registerPasskeyRoutes() {
	a.member("GET /passkeys", a.handlePasskeys)
	a.member("DELETE /passkeys/{id}", a.handleDeletePasskey)
	a.member("POST /passkeys/register/begin", a.handleBeginPasskey)
	a.member("POST /passkeys/register/finish", a.handleFinishPasskey)
	a.public("POST /passkeys/login/begin", a.handleBeginPasskeyLogin)
	a.public("POST /passkeys/login/finish", a.handleFinishPasskeyLogin)
}

// passkeyOwner is a user as the webauthn library wants to see one.
type passkeyOwner struct {
	user        User
	passkeys    []StoredPasskey
	credentials []webauthn.Credential // decoded from passkeys, in the same order
}

func (o passkeyOwner) WebAuthnID() []byte   { return []byte(o.user.ID) }
func (o passkeyOwner) WebAuthnName() string { return cmp.Or(o.user.Username, o.user.Email) }
func (o passkeyOwner) WebAuthnDisplayName() string {
	return cmp.Or(o.user.DisplayName, o.WebAuthnName())
}
func (o passkeyOwner) WebAuthnCredentials() []webauthn.Credential { return o.credentials }

// passkeyID is the id of the passkey with the given credential, or "".
func (o passkeyOwner) passkeyID(credentialID []byte) string {
	for _, p := range o.passkeys {
		if bytes.Equal(p.CredentialID, credentialID) {
			return p.ID
		}
	}
	return ""
}

func (a *Auth) withPasskeys(ctx context.Context, user User) (passkeyOwner, error) {
	owner := passkeyOwner{user: user}
	var err error
	if owner.passkeys, err = a.store.PasskeyCredentials(ctx, user.ID); err != nil {
		return passkeyOwner{}, err
	}
	owner.credentials = make([]webauthn.Credential, len(owner.passkeys))
	for i, p := range owner.passkeys {
		if err := json.Unmarshal(p.Credential, &owner.credentials[i]); err != nil {
			return passkeyOwner{}, fmt.Errorf("foxauth: read credential of passkey %s: %w", p.ID, err)
		}
	}
	return owner, nil
}

// ceremony is what the service remembers between the begin and the finish of a registration or a
// sign-in. It is the data of a one-time token whose secret the browser holds in a cookie.
type ceremony struct {
	Session webauthn.SessionData `json:"session"`
	// PasswordHash is the hash that was verified when a registration began.
	PasswordHash string `json:"password_hash,omitempty"`
}

// passkeyCookieName is the session cookie's name with a suffix, so the same rules apply to both.
func (a *Auth) passkeyCookieName() string { return a.cookieName() + "-passkey" }

func (a *Auth) saveCeremony(w http.ResponseWriter, r *http.Request, kind, userID string, c ceremony) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	secret := newSecret()
	if err := a.store.CreateToken(r.Context(), kind, hashSecret(secret), userID, data, a.cfg.Now().Add(ceremonyTTL)); err != nil {
		return err
	}
	a.setCookie(w, a.passkeyCookieName(), secret, int(ceremonyTTL/time.Second))
	return nil
}

// takeCeremony spends the ceremony this browser has begun, whatever becomes of it afterwards: a
// challenge that could be answered twice would let a recorded answer be used again. ErrUsed
// means there is none, or no longer. userID is empty for a sign-in.
func (a *Auth) takeCeremony(w http.ResponseWriter, r *http.Request, kind string) (c ceremony, userID string, err error) {
	cookie, err := r.Cookie(a.passkeyCookieName())
	if err != nil {
		return ceremony{}, "", ErrUsed
	}
	a.setCookie(w, a.passkeyCookieName(), "", -1)
	userID, data, err := a.store.TakeToken(r.Context(), kind, hashSecret(cookie.Value), a.cfg.Now())
	if err != nil {
		return ceremony{}, "", err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return ceremony{}, "", fmt.Errorf("foxauth: read passkey ceremony: %w", err)
	}
	return c, userID, nil
}

// logRefusal keeps the library's reason for the operator. Its Error is a short description; the
// details with data from the answer (DevInfo) are left out on purpose.
func (a *Auth) logRefusal(ctx context.Context, what string, err error) {
	a.cfg.Logger.DebugContext(ctx, "foxauth: "+what+" refused", "error", err.Error())
}

// handleBeginPasskey asks for the current password: a stolen session must not be enough to plant
// a way in that lasts longer than the session itself.
func (a *Auth) handleBeginPasskey(w http.ResponseWriter, r *http.Request) {
	var req struct{ Password string }
	if !readJSON(w, r, &req) {
		return
	}
	user, _ := UserFrom(r.Context()) // member: RequireUser has checked
	// An account without a password is refused here: it signs in somewhere else, and a passkey
	// would be a way around that provider's checks.
	hash, ok := a.checkOwnPassword(w, r, user, req.Password)
	if !ok {
		return
	}
	owner, err := a.withPasskeys(r.Context(), user)
	if err != nil {
		a.fail(w, r, "read passkeys", err)
		return
	}
	// AddPasskey decides. Asking here too saves the person a passkey on their device that the
	// service would then refuse.
	if len(owner.passkeys) >= MaxPasskeys {
		writeError(w, http.StatusConflict, "too_many_passkeys")
		return
	}
	options, session, err := a.webauthn.BeginRegistration(owner,
		webauthn.WithExclusions(webauthn.Credentials(owner.credentials).CredentialDescriptors()))
	if err == nil {
		err = a.saveCeremony(w, r, tokenPasskeyRegister, user.ID, ceremony{Session: *session, PasswordHash: hash})
	}
	if err != nil {
		a.fail(w, r, "begin passkey registration", err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func (a *Auth) handleFinishPasskey(w http.ResponseWriter, r *http.Request) {
	user, _ := UserFrom(r.Context())
	c, userID, err := a.takeCeremony(w, r, tokenPasskeyRegister)
	if err != nil && !errors.Is(err, ErrUsed) {
		a.fail(w, r, "take passkey ceremony", err)
		return
	}
	// Somebody else may have signed in to this browser since the ceremony began.
	if err != nil || userID != user.ID {
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return
	}
	name, err := cleanName(r.URL.Query().Get("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_name")
		return
	}
	var answer json.RawMessage
	if !readJSON(w, r, &answer) {
		return
	}

	credential, err := a.checkNewCredential(user, c.Session, answer)
	if err != nil {
		a.logRefusal(r.Context(), "passkey registration", err)
		writeError(w, http.StatusBadRequest, "invalid_passkey")
		return
	}
	data, err := json.Marshal(credential)
	if err != nil {
		a.fail(w, r, "encode passkey", err)
		return
	}
	p := StoredPasskey{
		Passkey:      Passkey{ID: newID(), Name: cmp.Or(name, defaultPasskeyName), CreatedAt: a.cfg.Now()},
		CredentialID: credential.ID,
		Credential:   data,
	}
	switch err := a.store.AddPasskey(r.Context(), user.ID, c.PasswordHash, p); {
	case errors.Is(err, ErrNotFound): // the password was changed since the beginning, or the account is gone
		switch _, err := a.store.UserByID(r.Context(), user.ID); {
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case err != nil:
			a.fail(w, r, "find user", err)
		default:
			writeError(w, http.StatusForbidden, "wrong_password")
		}
	case errors.Is(err, ErrTaken):
		writeError(w, http.StatusConflict, "passkey_exists")
	case errors.Is(err, ErrTooManyPasskeys):
		writeError(w, http.StatusConflict, "too_many_passkeys")
	case err != nil:
		a.fail(w, r, "add passkey", err)
	default:
		writeJSON(w, http.StatusCreated, newAPIPasskey(p.Passkey))
	}
}

func (a *Auth) checkNewCredential(user User, session webauthn.SessionData, answer []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return nil, err
	}
	return a.webauthn.CreateCredential(passkeyOwner{user: user}, session, parsed)
}

// handleBeginPasskeyLogin asks for no name: the browser offers the passkeys it has for this site,
// and the chosen one says whose it is. So the answer cannot tell who has an account.
func (a *Auth) handleBeginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	// Never given back: a ceremony takes its place in the database whether or not it is finished.
	if ok, retry := a.byPasskeyBegin.take(addressKey(a.clientIP(r))); !ok {
		tooManyAttempts(w, retry)
		return
	}
	// Anybody can leave ceremonies behind here, so the sweep must not wait for a sign-in.
	a.sweepExpired(r.Context(), a.cfg.Now())
	options, session, err := a.webauthn.BeginDiscoverableLogin()
	if err == nil {
		err = a.saveCeremony(w, r, tokenPasskeyLogin, "", ceremony{Session: *session})
	}
	if err != nil {
		a.fail(w, r, "begin passkey sign-in", err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func (a *Auth) handleFinishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	key := addressKey(a.clientIP(r))
	if ok, retry := a.byAddress.take(key); !ok {
		tooManyAttempts(w, retry)
		return
	}
	// A fault of ours is no guess, so it gives the attempt back, as sign-in by password does.
	fail := func(what string, err error) {
		a.byAddress.giveBack(key)
		a.fail(w, r, what, err)
	}

	c, _, err := a.takeCeremony(w, r, tokenPasskeyLogin)
	switch {
	case errors.Is(err, ErrUsed):
		writeError(w, http.StatusBadRequest, "ceremony_expired")
		return
	case err != nil:
		fail("take passkey ceremony", err)
		return
	}
	var answer json.RawMessage
	if !readJSON(w, r, &answer) {
		return
	}
	owner, credential, err := a.checkCredential(r.Context(), c.Session, answer)
	switch {
	case errors.Is(err, errPasskeyRefused):
		a.logRefusal(r.Context(), "passkey sign-in", err)
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	case err != nil:
		fail("look up passkey", err)
		return
	}

	passkeyID := owner.passkeyID(credential.ID)
	// As at sign-in by password: the new session first, then the old one goes.
	switch err := a.startPasskeySession(w, r, owner.user.ID, passkeyID); {
	case errors.Is(err, ErrNotFound): // deleted since it was checked
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	case err != nil:
		fail("start session", err)
		return
	}
	if err := a.endCurrentSession(r); err != nil {
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: end old session", "error", err)
	}
	// The person is signed in whatever happens here. ErrNotFound is a passkey deleted just now.
	if err := a.savePasskeyUse(r.Context(), passkeyID, credential); err != nil && !errors.Is(err, ErrNotFound) {
		a.cfg.Logger.ErrorContext(r.Context(), "foxauth: update passkey", "passkey", passkeyID, "error", err)
	}
	a.byAddress.giveBack(key)
	writeJSON(w, http.StatusOK, newAPIUser(owner.user))
}

// errPasskeyRefused means the answer of a sign-in is not good, as opposed to a fault of ours.
var errPasskeyRefused = errors.New("foxauth: passkey refused")

// checkCredential finds whose passkey answered and checks its signature. The credential it
// returns is the stored one, brought up to date by the answer.
func (a *Auth) checkCredential(ctx context.Context, session webauthn.SessionData, answer []byte) (passkeyOwner, *webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return passkeyOwner{}, nil, fmt.Errorf("%w: %w", errPasskeyRefused, err)
	}
	var owner passkeyOwner
	var fault error // the library would report a fault of the store as a refusal
	find := func(_, userHandle []byte) (webauthn.User, error) {
		user, err := a.store.UserByID(ctx, string(userHandle))
		if err == nil {
			owner, err = a.withPasskeys(ctx, user)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			fault = err
		}
		return owner, err
	}
	_, credential, err := a.webauthn.ValidatePasskeyLogin(find, session, parsed)
	switch {
	case fault != nil:
		return passkeyOwner{}, nil, fault
	case err != nil:
		return passkeyOwner{}, nil, fmt.Errorf("%w: %w", errPasskeyRefused, err)
	}
	return owner, credential, nil
}

// savePasskeyUse stores the credential as the sign-in left it: its counter and its flags are
// compared with the next answer.
func (a *Auth) savePasskeyUse(ctx context.Context, passkeyID string, credential *webauthn.Credential) error {
	if credential.Authenticator.CloneWarning {
		// Not refused: the counter of an honest authenticator can fall behind too, and the person
		// would be locked out. The mark is not stored, or every later sign-in would look the same.
		a.cfg.Logger.WarnContext(ctx, "foxauth: passkey counter did not grow, the passkey may have been copied", "passkey", passkeyID)
		credential.Authenticator.CloneWarning = false
	}
	data, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	return a.store.UpdatePasskey(ctx, passkeyID, data, a.cfg.Now())
}

// apiPasskey is how a passkey looks to the front end.
type apiPasskey struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	CreatedAt string  `json:"created_at"`
	LastUsed  *string `json:"last_used"` // null before the first sign-in
}

func newAPIPasskey(p Passkey) apiPasskey {
	out := apiPasskey{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt.UTC().Format(time.RFC3339)}
	if !p.LastUsed.IsZero() {
		used := p.LastUsed.UTC().Format(time.RFC3339)
		out.LastUsed = &used
	}
	return out
}

func (a *Auth) handlePasskeys(w http.ResponseWriter, r *http.Request) {
	user, _ := UserFrom(r.Context())
	passkeys, err := a.store.Passkeys(r.Context(), user.ID)
	if err != nil {
		a.fail(w, r, "list passkeys", err)
		return
	}
	out := make([]apiPasskey, 0, len(passkeys)) // [] and not null for none
	for _, p := range passkeys {
		out = append(out, newAPIPasskey(p))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDeletePasskey may delete the last one: only accounts with a password have passkeys. It
// does not end the sessions that are already open, not even one the passkey started: that is
// what POST /sessions/revoke-others is for.
func (a *Auth) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	user, _ := UserFrom(r.Context())
	// DeletePasskey only touches the user's own passkeys, so another person's id is just unknown.
	switch err := a.store.DeletePasskey(r.Context(), user.ID, r.PathValue("id")); {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	case err != nil:
		a.fail(w, r, "delete passkey", err)
	default:
		noContent(w)
	}
}
