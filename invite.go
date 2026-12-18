package foxauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// CreateInvite makes an invite for by (who may be the zero User) and returns it with its link.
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
// that has just been installed. It returns "" once an admin exists. A new link replaces the
// previous one. Setup links are accepted even when registration is Closed, and they are
// refused again at registration if an admin has appeared since.
func (a *Auth) SetupLink(ctx context.Context) (string, error) {
	admins, err := a.store.CountAdmins(ctx)
	if err != nil {
		return "", err
	}
	if admins > 0 {
		return "", nil
	}
	_, link, err := a.createInvite(ctx, "", NewInvite{Role: RoleAdmin}, true)
	return link, err
}

// usable says whether inv can still be spent. A setup link also dies when an admin exists;
// the store checks that again inside the registration transaction.
func (a *Auth) usable(ctx context.Context, inv Invite) (bool, error) {
	if !inv.UsedAt.IsZero() || !a.cfg.Now().Before(inv.ExpiresAt) {
		return false, nil
	}
	if inv.Setup {
		admins, err := a.store.CountAdmins(ctx)
		return admins == 0, err
	}
	return true, nil
}

// inviteByToken finds the invite a token belongs to; ok is false for an unknown token.
func (a *Auth) inviteByToken(ctx context.Context, token string) (inv Invite, ok bool, err error) {
	inv, err = a.store.InviteByHash(ctx, hashSecret(token))
	if errors.Is(err, ErrNotFound) {
		return Invite{}, false, nil
	}
	return inv, err == nil, err
}
