package foxauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	maxLettersPerHour = 3  // to one address, see byMail
	maxEmailChanges   = 30 // per account and attemptWindow
	mailTimeout       = 30 * time.Second
)

// MailKind says what a letter is about.
type MailKind string

// The letters the library sends. Config.MailText must have words for each of them.
const (
	MailReset             MailKind = "reset"              // the link chooses a new password
	MailConfirm           MailKind = "confirm"            // the link confirms the address
	MailAlreadyRegistered MailKind = "already_registered" // the link is the sign-in page, without a secret
)

func defaultMailText(site string, resetTTL, confirmTTL time.Duration) func(MailKind, string) (string, string) {
	return func(kind MailKind, link string) (subject, text string) {
		switch kind {
		case MailReset:
			return "Reset your password for " + site, fmt.Sprintf(`Follow this link to choose a new password for %s:

%s

The link works once, for %s. If you did not ask for it, ignore this letter: your password stays as it is.
`, site, link, lifetime(resetTTL))
		case MailConfirm:
			return "Confirm your email address for " + site, fmt.Sprintf(`Follow this link to confirm your email address for %s:

%s

The link works once, for %s. If you did not ask for it, ignore this letter: nothing will happen.
`, site, link, lifetime(confirmTTL))
		default: // MailAlreadyRegistered
			return "You already have an account at " + site, fmt.Sprintf(`Somebody tried to register at %s with this email address, but it already has an account. You can sign in here:

%s

If you have forgotten your password, you can ask for a new one there. If it was not you, ignore this letter: nothing has changed.
`, site, link)
		}
	}
}

// lifetime writes a duration for people: "24 hours", "1 hour", "90 minutes".
func lifetime(d time.Duration) string {
	n, unit := int(d/time.Minute), "minute"
	if d >= time.Hour && d%time.Hour == 0 {
		n, unit = int(d/time.Hour), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// Wait blocks until the letters under way are sent or have failed, which takes at most about
// half a minute. Call it when the service stops, after http.Server.Shutdown, or they are lost.
func (a *Auth) Wait() { a.letters.Wait() }

// inBackground runs f without holding up the answer, so that neither a slow mail server nor the
// work of finding an account shows in how long the answer takes. The request's context ends with
// the request, so f gets one that does not, with its own time limit.
func (a *Auth) inBackground(ctx context.Context, f func(context.Context)) {
	a.letters.Go(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailTimeout)
		defer cancel()
		f(ctx)
	})
}

func (a *Auth) registerEmailRoutes() {
	a.public("POST /password/forgot", a.handleForgotPassword)
	a.member("POST /email", a.handleChangeEmail)
	a.public("POST /email/confirm", a.handleConfirmEmail)
}

func writeStatus(w http.ResponseWriter, code int, status string) {
	writeJSON(w, code, map[string]string{"status": status})
}

// handleForgotPassword answers the same whatever the address is, and before looking for it:
// the answer must not tell a visitor who has an account here.
func (a *Auth) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Email string }
	if !readJSON(w, r, &req) {
		return
	}
	// Never given back: a success would be as telling as the answer.
	if ok, retry := a.byForgot.take(addressKey(a.clientIP(r))); !ok {
		tooManyAttempts(w, retry)
		return
	}
	if email, err := normalizeEmail(req.Email); err == nil && a.cfg.Mailer != nil {
		a.inBackground(r.Context(), func(ctx context.Context) { a.sendResetLetter(ctx, email) })
	}
	writeJSON(w, http.StatusAccepted, struct{}{})
}

func (a *Auth) sendResetLetter(ctx context.Context, email string) {
	// Before the token is made: it replaces the one in the last letter, which must keep working
	// when no new letter goes out.
	if ok, _ := a.byResetMail.take(email); !ok {
		return
	}
	secret := newSecret()
	err := a.store.CreateResetTokenByEmail(ctx, hashSecret(secret), email, a.cfg.Now().Add(a.cfg.ResetTTL))
	if err != nil {
		if !errors.Is(err, ErrNotFound) { // ErrNotFound: no account that a letter may reset
			a.cfg.Logger.ErrorContext(ctx, "foxauth: create reset token", "error", err)
		}
		return
	}
	a.deliver(ctx, MailReset, email, fragmentLink(a.cfg.PublicURL, a.cfg.Links.Reset, secret))
}

func (a *Auth) handleChangeEmail(w http.ResponseWriter, r *http.Request) {
	var req struct{ Email, Password string }
	if !readJSON(w, r, &req) {
		return
	}
	// An empty address means "none", which an account that signs in by it cannot have.
	email := ""
	if req.Email != "" || a.cfg.Identifier == ByEmail {
		var err error
		if email, err = normalizeEmail(req.Email); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_email")
			return
		}
	}
	user, _ := UserFrom(r.Context()) // member: RequireUser has checked
	// Each request may send a letter to a different address, which the letter limit does not stop.
	if ok, retry := a.byEmailChange.take(user.ID); !ok {
		tooManyAttempts(w, retry)
		return
	}
	hash, ok := a.checkOwnPassword(w, r, user, req.Password)
	if !ok {
		return
	}

	confirm := email != "" && a.cfg.Mailer != nil
	var err error
	if confirm {
		err = a.askToConfirm(r.Context(), user.ID, hash, email)
	} else {
		err = a.store.SetEmail(r.Context(), user.ID, hash, email)
	}
	switch {
	case errors.Is(err, ErrNotFound): // the password was reset since it was checked, or the account is gone
		writeError(w, http.StatusForbidden, "wrong_password")
		return
	case errors.Is(err, ErrEmailTaken): // only without a mailer, see askToConfirm
		writeError(w, http.StatusConflict, "email_taken")
		return
	case err != nil:
		a.fail(w, r, "change email", err)
		return
	}
	if confirm {
		writeStatus(w, http.StatusAccepted, "confirm_email")
		return
	}
	if user, err = a.store.UserByID(r.Context(), user.ID); err != nil {
		a.fail(w, r, "read user", err)
		return
	}
	writeJSON(w, http.StatusOK, newAPIUser(user))
}

// askToConfirm sends a letter with which the address of userID becomes email. passwordHash is
// the hash that was just verified; if it is no longer stored the error is ErrNotFound.
//
// An address that somebody else has confirmed is no error: only the letter is left out. The
// letter count and the stored tokens end up the same as for a free address, or the caller could
// find out who has an account by watching their own links. Nobody ever sees the token made for it.
func (a *Auth) askToConfirm(ctx context.Context, userID, passwordHash, email string) error {
	if ok, _ := a.byMail.take(email); !ok {
		// No letter, so no new token: the link in the last letter to this address must keep working.
		// A link for another address is dead all the same, because this request is the newer one.
		return a.store.DropOtherEmailTokens(ctx, userID, email)
	}
	secret := newSecret()
	err := a.store.CreateEmailToken(ctx, hashSecret(secret), userID, passwordHash, email, a.cfg.Now().Add(a.cfg.ConfirmTTL))
	if err != nil {
		return err
	}
	owner, err := a.confirmedOwner(ctx, email)
	if err != nil {
		return err
	}
	if owner != "" && owner != userID {
		return nil
	}
	link := fragmentLink(a.cfg.PublicURL, a.cfg.Links.Confirm, secret)
	a.inBackground(ctx, func(ctx context.Context) { a.deliver(ctx, MailConfirm, email, link) })
	return nil
}

// confirmedOwner returns the id of the account that has confirmed the address, or "". An account
// that never confirmed it does not count: it loses the address to whoever does (see Store).
func (a *Auth) confirmedOwner(ctx context.Context, email string) (userID string, err error) {
	owner, err := a.store.UserByEmail(ctx, email)
	if errors.Is(err, ErrNotFound) || err == nil && !owner.EmailConfirmed {
		return "", nil
	}
	return owner.ID, err
}

// pendingRegistration is a registration that waits for its address to be confirmed. It lives
// only in the data of a confirm token without a user. No account exists meanwhile, so nobody can
// hold an address that is not theirs. An invite is used only when the registration is completed,
// so several may wait on one invite, and the first to be confirmed gets it.
type pendingRegistration struct {
	Email        string `json:"email"`
	DisplayName  string `json:"display_name"`
	PasswordHash string `json:"password_hash"`
	InviteHash   []byte `json:"invite_hash,omitempty"` // of the invite's token; nil: none
}

// errInviteGone means the invite of a pending registration can no longer be used.
var errInviteGone = errors.New("foxauth: invite is no longer usable")

// askToConfirmRegistration puts nu aside and sends the letter that completes it. When somebody
// has already confirmed the address, they get another letter instead and everything else is the
// same, down to a token nobody will ever see: the visitor must not notice the difference.
func (a *Auth) askToConfirmRegistration(ctx context.Context, nu NewUser, invite []byte) error {
	if ok, _ := a.byMail.take(nu.Email); !ok {
		return nil
	}
	data, err := json.Marshal(pendingRegistration{nu.Email, nu.DisplayName, nu.PasswordHash, invite})
	if err != nil {
		return err
	}
	secret := newSecret()
	if err := a.store.CreateToken(ctx, tokenConfirm, hashSecret(secret), "", data, a.cfg.Now().Add(a.cfg.ConfirmTTL)); err != nil {
		return err
	}
	kind, link := MailConfirm, fragmentLink(a.cfg.PublicURL, a.cfg.Links.Confirm, secret)
	owner, err := a.confirmedOwner(ctx, nu.Email)
	if err != nil {
		return err
	}
	if owner != "" {
		kind, link = MailAlreadyRegistered, a.cfg.PublicURL+a.cfg.Links.Login
	}
	a.inBackground(ctx, func(ctx context.Context) { a.deliver(ctx, kind, nu.Email, link) })
	return nil
}

func (a *Auth) handleConfirmEmail(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token string }
	if !readJSON(w, r, &req) {
		return
	}
	key := addressKey(a.clientIP(r))
	if ok, retry := a.byConfirm.take(key); !ok {
		tooManyAttempts(w, retry)
		return
	}

	// The letter looks the same for an account and for a registration that waits; only the store
	// knows which of them the token belongs to.
	hash, now := hashSecret(req.Token), a.cfg.Now()
	status := "confirmed"
	err := a.store.ConfirmEmail(r.Context(), hash, now)
	if errors.Is(err, ErrUsed) {
		status = "registered"
		err = a.confirmRegistration(r.Context(), hash, now)
	}
	if errors.Is(err, ErrUsed) && !errors.Is(err, ErrOnRegister) {
		writeError(w, http.StatusNotFound, "link_invalid")
		return
	}
	a.byConfirm.giveBack(key) // a token that exists, or a fault of ours, was no guess
	switch {
	case errors.Is(err, ErrOnRegister): // the service's own error, whatever it wraps: first
		a.fail(w, r, "register", err)
	case errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, "email_taken")
	case errors.Is(err, errInviteGone):
		writeError(w, http.StatusNotFound, "invite_invalid")
	case err != nil:
		a.fail(w, r, "confirm email", err)
	default:
		writeStatus(w, http.StatusOK, status)
	}
}

// confirmRegistration creates the account of a registration that waited. It does not sign
// anybody in: the letter may have been opened by the owner of the address while the password was
// chosen by somebody else, and then the owner must end up resetting it, not using the account.
// ErrUsed means there is no such registration, or the service would not accept it any more: its
// settings may have changed since. errInviteGone means it came with an invite that is not good now.
func (a *Auth) confirmRegistration(ctx context.Context, tokenHash []byte, now time.Time) error {
	if a.cfg.Identifier != ByEmail {
		return ErrUsed
	}
	userID, data, err := a.store.TakeToken(ctx, tokenConfirm, tokenHash, now)
	if err != nil {
		return err
	}
	if userID != "" { // a change of address whose account is gone
		return ErrUsed
	}
	var p pendingRegistration
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("foxauth: read pending registration: %w", err)
	}
	inv, err := a.inviteByHash(ctx, p.InviteHash)
	if err != nil {
		return err
	}
	if p.InviteHash != nil {
		usable, err := a.usable(ctx, inv)
		if err != nil {
			return err
		}
		if !usable {
			return errInviteGone
		}
	}
	if _, refused := a.modeRefusal(p.InviteHash, inv); refused != "" {
		return ErrUsed
	}
	_, err = a.store.Register(ctx, NewUser{
		User: User{
			ID: newID(), Email: p.Email, EmailConfirmed: true, DisplayName: p.DisplayName,
			Role: RoleUser, CreatedAt: now,
		},
		PasswordHash: p.PasswordHash,
	}, p.InviteHash, a.signInWays())
	if errors.Is(err, ErrUsed) && !errors.Is(err, ErrOnRegister) { // used since the look
		return errInviteGone
	}
	return err
}

// deliver writes one letter and sends it. The answer has been given by now, so a failure is
// only logged.
func (a *Auth) deliver(ctx context.Context, kind MailKind, to, link string) {
	subject, text := a.cfg.MailText(kind, link)
	if err := a.cfg.Mailer.Send(ctx, Message{To: to, Subject: subject, Text: text}); err != nil {
		a.cfg.Logger.ErrorContext(ctx, "foxauth: send letter", "kind", string(kind), "error", redactLetter(err.Error(), to, link))
	}
}

// redactLetter takes the link, its secret and the name in front of the @ out of an error. Mail
// servers repeat the recipient in their refusals, and the domain is enough to find the cause.
func redactLetter(s, to, link string) string {
	const redacted = "[redacted]"
	name, _, _ := strings.Cut(to, "@")
	_, secret, _ := strings.Cut(link, "#token=")
	s = strings.ReplaceAll(s, link, redacted)
	if secret != "" {
		s = strings.ReplaceAll(s, secret, redacted)
	}
	// With its @ the name is certain. Alone it counts only as a whole word, or a name like "a"
	// would turn the rest of the message into noise.
	quoted := regexp.QuoteMeta(name)
	s = regexp.MustCompile(`(?i)`+quoted+`@`).ReplaceAllLiteralString(s, redacted+"@")
	if wordAtStart.MatchString(name) {
		quoted = `\b` + quoted
	}
	if wordAtEnd.MatchString(name) {
		quoted += `\b`
	}
	return regexp.MustCompile(`(?i)`+quoted).ReplaceAllLiteralString(s, redacted)
}

// \b needs a letter or digit on one side, and a name may begin or end with something else ("fox+").
var (
	wordAtStart = regexp.MustCompile(`^\w`)
	wordAtEnd   = regexp.MustCompile(`\w$`)
)
