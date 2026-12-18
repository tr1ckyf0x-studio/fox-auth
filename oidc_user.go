package foxauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

const (
	maxUsernameLength = 32 // as in usernamePattern
	// maxNumberedNames is how many names are tried, "otto" and "otto-2" to "otto-20", before a random one.
	maxNumberedNames = 20
)

// admits says whether the person is in the required group, if there is one.
func (c *oidcClient) admits(id oidcIdentity) bool {
	return c.cfg.RequiredGroup == "" || slices.Contains(id.groups, c.cfg.RequiredGroup)
}

// refuseOIDC turns away somebody who is not in the required group. If they have an account, they were
// in it once, and what that gave them ends now: the sessions on every device and, where the provider
// decides the roles, the role. The result is always an error, for finishOIDC to return.
func (a *Auth) refuseOIDC(w http.ResponseWriter, r *http.Request, id oidcIdentity) error {
	refusal := &oidcRefusal{oidcNoAccess, "not in the required group"}
	user, err := a.store.UserByIdentity(r.Context(), a.oidc.cfg.Issuer, id.subject)
	if errors.Is(err, ErrNotFound) {
		return refusal
	}
	if err != nil {
		return fmt.Errorf("find user to shut out: %w", err)
	}
	if err := a.store.ShutOut(r.Context(), user.ID, a.oidc.cfg.AdminGroup != ""); err != nil {
		return fmt.Errorf("shut out: %w", err)
	}
	if current, ok := UserFrom(r.Context()); ok && current.ID == user.ID {
		a.clearCookie(w)
	}
	return refusal
}

// oidcUser returns the id of the account of a person the provider vouches for, and makes the
// account if the person may have one. Only the issuer and the subject find an account: the name
// and the address are whatever the provider lets people write there.
func (a *Auth) oidcUser(ctx context.Context, id oidcIdentity, invite []byte) (userID string, err error) {
	userID, err = a.knownOIDCUser(ctx, id)
	if !errors.Is(err, ErrNotFound) {
		return userID, err
	}
	userID, err = a.registerOIDCUser(ctx, id, invite)
	if err != nil {
		// The same person may have finished in another tab meanwhile. Then the account is there, and
		// that is why the name, the address or the invite is taken.
		if known, lookupErr := a.knownOIDCUser(ctx, id); lookupErr == nil {
			return known, nil
		}
	}
	return userID, err
}

// knownOIDCUser finds the account of an identity and gives it the role the provider says.
func (a *Auth) knownOIDCUser(ctx context.Context, id oidcIdentity) (userID string, err error) {
	user, err := a.store.UserByIdentity(ctx, a.oidc.cfg.Issuer, id.subject)
	if err != nil {
		return "", err
	}
	if a.oidc.cfg.AdminGroup != "" {
		if err := a.store.SyncRole(ctx, user.ID, a.oidc.role(id)); err != nil {
			return "", err
		}
	}
	return user.ID, nil
}

// role is the role of a new account, and of every account if there is an AdminGroup.
func (c *oidcClient) role(id oidcIdentity) Role {
	if c.cfg.AdminGroup != "" && slices.Contains(id.groups, c.cfg.AdminGroup) {
		return RoleAdmin
	}
	return RoleUser
}

// registerOIDCUser makes an account for a new identity, if it may have one.
func (a *Auth) registerOIDCUser(ctx context.Context, id oidcIdentity, invite []byte) (userID string, err error) {
	invite, err = a.admitOIDC(ctx, invite)
	if err != nil {
		return "", err
	}
	nu := a.newOIDCUser(id)
	base := nu.Username
	for try := 1; ; {
		_, err := a.store.Register(ctx, nu, invite, a.signInWays())
		switch {
		case errors.Is(err, ErrOnRegister): // the service's own error, whatever it wraps: first
			return "", err
		case errors.Is(err, ErrUsernameTaken) && try <= maxNumberedNames:
			try++
			nu.Username = anotherUsername(base, try)
		case errors.Is(err, ErrEmailTaken) && nu.Email != "":
			if a.cfg.Identifier == ByEmail && nu.EmailConfirmed {
				return "", &oidcRefusal{"email_taken", "another account has confirmed the address"}
			}
			nu.Email, nu.EmailConfirmed = "", false
		case errors.Is(err, ErrUsed): // since the look in admitOIDC
			return "", errOIDCInvite
		case err != nil:
			return "", fmt.Errorf("register: %w", err)
		default:
			return nu.ID, nil
		}
	}
}

var errOIDCInvite = &oidcRefusal{"invite_invalid", "the invite cannot be used"}

// admitOIDC says whether a new identity may have an account, and returns the invite to claim with
// it: nil for none. A member of the required group may, whatever the registration mode, and an
// invite that the mode does not accept is then left alone. For everybody else the rules are
// those of /register.
func (a *Auth) admitOIDC(ctx context.Context, hash []byte) (invite []byte, err error) {
	inv, err := a.inviteByHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	if _, refused := a.modeRefusal(hash, inv); refused != "" {
		switch {
		case a.oidc.cfg.RequiredGroup != "":
			return nil, nil
		case refused == "invite_required":
			return nil, &oidcRefusal{oidcNoAccess, "a new account needs an invite"}
		}
		return nil, &oidcRefusal{refused, "no account yet"}
	}
	if hash == nil {
		return nil, nil
	}
	usable, err := a.usable(ctx, inv)
	if err != nil {
		return nil, err
	}
	if !usable {
		return nil, errOIDCInvite
	}
	return hash, nil
}

// newOIDCUser fills a new account with what the provider says. This is the only time the profile is
// read: what the person changes at the provider later does not show here.
func (a *Auth) newOIDCUser(id oidcIdentity) NewUser {
	nu := NewUser{
		User:   User{ID: newID(), Role: a.oidc.role(id), CreatedAt: a.cfg.Now()},
		Issuer: a.oidc.cfg.Issuer, Subject: id.subject,
		FixedRole: a.oidc.cfg.AdminGroup != "",
	}
	if a.cfg.Identifier == ByUsername {
		nu.Username = usernameFrom(id.text("preferred_username"))
	}
	if name, err := cleanName(id.text("name")); err == nil {
		nu.DisplayName = name
	}
	if email, err := normalizeEmail(id.text("email")); err == nil {
		// Some providers write the boolean as a string.
		verified := id.claims["email_verified"]
		nu.EmailConfirmed = verified == true || verified == "true"
		// With a mailer no unproven address is ever stored, see Store.
		if nu.EmailConfirmed || a.cfg.Mailer == nil {
			nu.Email = email
		}
	}
	return nu
}

// usernameFrom makes a valid username out of what the provider calls the person.
func usernameFrom(s string) string {
	if at := strings.Index(s, "@"); at > 0 { // an address, as Google and Entra ID have it
		s = s[:at]
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'z', '0' <= r && r <= '9', r == '.', r == '_', r == '-':
			return r
		case 'A' <= r && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '-'
	}, s)
	s = strings.TrimLeft(s, "._-") // a name begins with a letter or a digit
	name, err := normalizeUsername(s[:min(len(s), maxUsernameLength)])
	if err != nil {
		return "user"
	}
	return name
}

// anotherUsername is the n-th name to try when base is taken.
func anotherUsername(base string, n int) string {
	suffix := fmt.Sprintf("-%d", n)
	if n > maxNumberedNames {
		suffix = "-" + strings.ToLower(rand.Text()[:8])
	}
	return base[:min(len(base), maxUsernameLength-len(suffix))] + suffix
}
