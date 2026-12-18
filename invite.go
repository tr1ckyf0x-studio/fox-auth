package foxauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	maxInviteData = 16 << 10
	maxInviteNote = 200
)

// ErrInvalidInvite is wrapped by CreateInvite's complaints about its input.
var ErrInvalidInvite = errors.New("foxauth: invalid invite")

// Invite lets one person register. Its link carries a secret that is shown once, when the
// invite is made; only the SHA-256 of it is stored.
type Invite struct {
	ID, Note, CreatedBy, UsedBy  string
	Role                         Role
	Data                         json.RawMessage // defined by the service, at most 16 KB, given to OnRegister
	CreatedAt, ExpiresAt, UsedAt time.Time       // UsedAt is the zero time while unused
	Setup                        bool            // the link that makes the first admin, see SetupLink
}

// NewInvite is what a service chooses for an invite. Role is user when empty.
type NewInvite struct {
	Note string
	Role Role
	Data json.RawMessage
}

// CreateInvite makes an invite for by and returns it with its link. by may be the zero User, for an
// invite of the service itself. Otherwise an invite for an admin works only while by is an admin.
// The link is the only place the secret ever appears. Services call it directly as well as
// through the admin route, so it checks its input itself.
func (a *Auth) CreateInvite(ctx context.Context, by User, in NewInvite) (inv Invite, link string, err error) {
	return a.createInvite(ctx, by.ID, in, false)
}

func (a *Auth) createInvite(ctx context.Context, createdBy string, in NewInvite, setup bool) (Invite, string, error) {
	if in.Role == "" {
		in.Role = RoleUser
	}
	if err := in.check(); err != nil {
		return Invite{}, "", err
	}
	if in.Data != nil && string(in.Data) == "null" {
		in.Data = nil
	}

	now := a.cfg.Now()
	inv := Invite{
		ID: newID(), Note: in.Note, CreatedBy: createdBy, Role: in.Role, Data: in.Data,
		CreatedAt: now, ExpiresAt: now.Add(a.cfg.InviteTTL), Setup: setup,
	}
	secret := newSecret()
	if err := a.store.CreateInvite(ctx, inv, hashSecret(secret)); err != nil {
		return Invite{}, "", err
	}
	path := a.cfg.Links.Invite
	if setup {
		path = a.cfg.Links.Setup
	}
	return inv, fragmentLink(a.cfg.PublicURL, path, secret), nil
}

func (in NewInvite) check() error {
	switch {
	case in.Role != RoleUser && in.Role != RoleAdmin:
		return fmt.Errorf("%w: role %q", ErrInvalidInvite, in.Role)
	case utf8.RuneCountInString(in.Note) > maxInviteNote:
		return fmt.Errorf("%w: note is longer than %d characters", ErrInvalidInvite, maxInviteNote)
	case len(in.Data) > maxInviteData:
		return fmt.Errorf("%w: data is longer than %d bytes", ErrInvalidInvite, maxInviteData)
	case len(in.Data) > 0 && !json.Valid(in.Data):
		return fmt.Errorf("%w: data is not valid JSON", ErrInvalidInvite)
	}
	return nil
}

// SetupLink makes the link that turns whoever opens it into the first admin, for a service
// that has just been installed. It returns "" once there is an admin who can sign in. Setup links are
// accepted even when registration is Closed, and they are refused again at registration if such an
// admin has appeared since.
//
// After a change of settings, such as another Identifier or OIDC switched off, the admins may all be
// left without a way in. Then there is a link again, and the log has a warning.
//
// Calling it again replaces the previous link. A service that calls it at every start therefore
// also ends a first admin's registration that is still waiting for its letter to be opened; the
// new link, which such a service writes to its log, lets them start over.
//
// Where people sign in by email and there is a Mailer, the admin's account exists only once its
// address is confirmed, like any other. The first admin therefore needs letters that arrive; if
// none comes, the log says why.
func (a *Auth) SetupLink(ctx context.Context) (string, error) {
	able, err := a.store.CountAbleAdmins(ctx, a.signInWays())
	if err != nil || able > 0 {
		return "", err
	}
	admins, err := a.store.CountAdmins(ctx)
	if err != nil {
		return "", err
	}
	_, link, err := a.createInvite(ctx, "", NewInvite{Role: RoleAdmin}, true)
	if err == nil && admins > 0 {
		a.cfg.Logger.WarnContext(ctx, "foxauth: no admin can sign in, so there is a setup link again. "+
			"Perhaps Identifier was changed, or OIDC was switched off or has another Issuer: "+
			"their accounts have no login name or no provider now", "admins", admins)
	}
	return link, err
}

// signInWays are the ways to sign in that the settings offer.
func (a *Auth) signInWays() SignInWays {
	ways := SignInWays{Identifier: a.cfg.Identifier}
	if a.cfg.OIDC != nil {
		ways.Issuer = a.cfg.OIDC.Issuer
	}
	return ways
}

// usable says whether inv can still be spent; a missing invite cannot. A setup link also dies
// when an admin can sign in, and an invite that grants admin when its creator no longer is one. The store
// checks all of it again inside the registration transaction.
func (a *Auth) usable(ctx context.Context, inv *Invite) (bool, error) {
	if inv == nil || !inv.UsedAt.IsZero() || !a.cfg.Now().Before(inv.ExpiresAt) {
		return false, nil
	}
	if inv.Setup {
		able, err := a.store.CountAbleAdmins(ctx, a.signInWays())
		return able == 0, err
	}
	if inv.Role == RoleAdmin && inv.CreatedBy != "" {
		creator, err := a.store.UserByID(ctx, inv.CreatedBy)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil && creator.Role == RoleAdmin, err
	}
	return true, nil
}

// inviteHash is the hash of an invite's token, or nil for an empty one: no invite at all.
func inviteHash(token string) []byte {
	if token == "" {
		return nil
	}
	return hashSecret(token)
}

// inviteByHash finds an invite by the hash of its token: nil for a nil or unknown hash.
func (a *Auth) inviteByHash(ctx context.Context, hash []byte) (*Invite, error) {
	if hash == nil {
		return nil, nil
	}
	inv, err := a.store.InviteByHash(ctx, hash)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (a *Auth) registerInviteRoutes() {
	a.public("POST /invite/check", a.handleInviteCheck)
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
		tooManyAttempts(w, retry)
	}
	return ok
}

func (a *Auth) handleInviteCheck(w http.ResponseWriter, r *http.Request) {
	var req struct{ Token string }
	if !readJSON(w, r, &req) {
		return
	}
	key := addressKey(a.clientIP(r))
	if !a.takeInviteAttempt(w, key) {
		return
	}
	// Looking is not using: the invite stays as it was.
	hash := inviteHash(req.Token)
	inv, err := a.inviteByHash(r.Context(), hash)
	usable := false
	if err == nil {
		if _, refused := a.modeRefusal(hash, inv); refused == "" {
			usable, err = a.usable(r.Context(), inv)
		}
	}
	switch {
	case err != nil:
		a.byInvite.giveBack(key) // a fault of ours is no guess
		a.fail(w, r, "check invite", err)
	case !usable:
		writeError(w, http.StatusNotFound, "invite_invalid")
	default:
		// A good token was no guess: a shared address may check many invites.
		a.byInvite.giveBack(key)
		writeJSON(w, http.StatusOK, struct{}{})
	}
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

// tooManyAttempts answers 429 with the time until the window ends.
func tooManyAttempts(w http.ResponseWriter, retryAfter time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int((retryAfter+time.Second-1)/time.Second))))
	writeError(w, http.StatusTooManyRequests, "too_many_attempts")
}
