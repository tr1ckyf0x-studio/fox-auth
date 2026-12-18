package foxauth

import (
	"context"
	"errors"
	"time"
)

// The answers of a Store that are not faults. Callers find them with errors.Is.
var (
	ErrNotFound = errors.New("foxauth: not found")
	// ErrTaken means a unique value (username, email, credential id) is in use.
	ErrTaken = errors.New("foxauth: already taken")
	// ErrUsed means a one-time secret cannot be spent: it was spent before, has expired or is unknown.
	ErrUsed = errors.New("foxauth: already used")

	// ErrLastAdmin means the change would leave the service without an admin.
	ErrLastAdmin = errors.New("foxauth: that is the last admin")
	// ErrTooManyPasskeys means the account has MaxPasskeys already.
	ErrTooManyPasskeys = errors.New("foxauth: too many passkeys")
	// ErrNoPassword means the account has no password, so there is nothing to reset.
	ErrNoPassword = errors.New("foxauth: account has no password")

	// ErrOnRegister wraps what the service's OnRegister hook returned, so that an error of the
	// hook is never taken for the store's own answer, whatever it wraps.
	ErrOnRegister = errors.New("foxauth: OnRegister failed")

	// ErrUsernameTaken and ErrEmailTaken say which value it was; both are also ErrTaken.
	ErrUsernameTaken error = takenError{"foxauth: username is already taken"}
	ErrEmailTaken    error = takenError{"foxauth: email is already taken"}
	// ErrIdentityTaken means the person at the OIDC provider has an account already. It is reported
	// before the other two, which the same person's second registration would run into as well.
	ErrIdentityTaken error = takenError{"foxauth: identity already has an account"}
)

type takenError struct{ msg string }

func (e takenError) Error() string        { return e.msg }
func (e takenError) Is(target error) bool { return target == ErrTaken }

// SignInWays are the ways in that the current settings offer. An admin who came by another one, before
// the settings changed, is still an admin but cannot sign in. Somebody can sign in who has a password and
// the login name that Identifier asks for, or an identity at the provider. A passkey does not
// count: it works whatever the settings, but only while its device is at hand.
type SignInWays struct {
	Identifier Identifier // empty means ByUsername, as in Config
	Issuer     string     // of the OIDC provider; empty: there is none
}

// Store keeps everything the library remembers. Package sqlite implements it.
// Every lookup that finds nothing returns ErrNotFound.
//
// Whoever confirms an email address gets it. When an address becomes confirmed (ConfirmEmail, or
// CreateUser and Register with EmailConfirmed), the same transaction clears it from another
// account that never confirmed it; that account keeps everything else, its sessions included.
// With a Mailer no such address is stored, so it can only date from a time without one.
// An address another account has confirmed is ErrEmailTaken.
type Store interface {
	// CreateUser stores u as it is: its names must be normalised already. CreateUser and Register refuse an
	// empty id, and they, SetRole and SyncRole refuse a role that is not one of the two.
	CreateUser(ctx context.Context, u NewUser) (User, error)
	UserByID(ctx context.Context, id string) (User, error)
	UserByUsername(ctx context.Context, username string) (User, error)
	UserByEmail(ctx context.Context, email string) (User, error)
	// UserByIdentity finds the account of a person at an OIDC provider, by the exact issuer and
	// subject. CreateUser and Register store them with the account.
	UserByIdentity(ctx context.Context, issuer, subject string) (User, error)
	// PasswordHash is empty for an account without a password.
	PasswordHash(ctx context.Context, userID string) (string, error)
	// ChangePassword replaces the hash, ends the user's sessions except keepSessionID and removes
	// the user's outstanding reset and confirmation links, in one transaction: a new password that
	// left an old session or link alive would be half a change. A pending change of address counts
	// too: somebody who knew the old password may have asked for it. An empty keepSessionID ends every session.
	// A non-empty oldHash makes the change conditional: it applies only while oldHash is still
	// the stored hash, otherwise nothing changes and the answer is ErrNotFound (as it is for an
	// unknown user). An empty oldHash is unconditional, for a reset. A reset also deletes the
	// user's passkeys: it is how a person takes back a stolen account, and whoever stole it may
	// have added one. An ordinary change keeps them.
	ChangePassword(ctx context.Context, userID, oldHash, newHash, keepSessionID string) error
	// ReplacePasswordHash swaps old for new only while the user still has old, so a password
	// changed meanwhile is not undone. ErrNotFound means the hash is no longer old (or no such user).
	ReplacePasswordHash(ctx context.Context, userID, old, new string) error
	Users(ctx context.Context) ([]User, error)
	// DeleteUser also removes the user's sessions, passkeys, identities and tokens. The last admin is ErrLastAdmin.
	DeleteUser(ctx context.Context, id string) error
	// CountAdmins counts every admin, also those who cannot sign in now.
	CountAdmins(ctx context.Context) (int, error)
	// CountAbleAdmins counts the admins who can sign in by one of ways, see SignInWays.
	CountAbleAdmins(ctx context.Context, ways SignInWays) (int, error)
	// SetRole refuses to demote the last admin (ErrLastAdmin). The check and the change are one
	// atomic step, so two admins demoting each other leave one.
	SetRole(ctx context.Context, userID string, role Role) error
	// SyncRole sets the role without the last-admin check. It is for roles that an identity
	// provider decides: the provider's word wins, even if it leaves no admin.
	SyncRole(ctx context.Context, userID string, role Role) error
	// ShutOut ends all the user's sessions and, if demote, makes the role user, in one transaction. It
	// is for a person whom the identity provider no longer lets in. Like SyncRole it has no
	// last-admin check: the provider's word wins, even if it leaves no admin. An account that is
	// gone is no error, as there is nothing left to end.
	ShutOut(ctx context.Context, userID string, demote bool) error

	// CreateToken stores a one-time secret of the given kind under its SHA-256. A non-empty userID
	// first removes that user's older tokens of the same kind, so only the newest link works;
	// an empty userID (for something that belongs to nobody yet) removes nothing.
	CreateToken(ctx context.Context, kind string, hash []byte, userID string, data []byte, expires time.Time) error
	// TakeToken spends a token. It is one DELETE ... RETURNING, so two simultaneous uses cannot
	// both win. A token that is unknown, spent or expired at now is ErrUsed.
	TakeToken(ctx context.Context, kind string, hash []byte, now time.Time) (userID string, data []byte, err error)

	// CreateEmailToken stores a confirm token with which userID's address becomes email, in place of
	// the user's older confirm tokens. Like CreatePasswordSession it applies only while
	// passwordHash, the hash that was verified, is still the stored one; otherwise ErrNotFound.
	CreateEmailToken(ctx context.Context, hash []byte, userID, passwordHash, email string, expires time.Time) error
	// DropOtherEmailTokens removes userID's confirm tokens for any address but email.
	DropOtherEmailTokens(ctx context.Context, userID, email string) error
	// CreateResetTokenByEmail stores a reset token for the account with that address, in place of
	// its older ones, if the address is confirmed and the account has a password; otherwise it is
	// ErrNotFound. Finding the account and storing the token is one atomic step, so a link can
	// never be made for an address the account has just given up.
	CreateResetTokenByEmail(ctx context.Context, hash []byte, email string, expires time.Time) error
	// ConfirmEmail spends a token made by CreateEmailToken and gives the account its address, as
	// confirmed, in one transaction. If the address differs from the old one, the account's reset
	// tokens are removed too: they went to the old address. ErrUsed means the token is unknown,
	// spent, expired or not an account's (a registration that waits, see TakeToken); ErrEmailTaken
	// changes nothing.
	ConfirmEmail(ctx context.Context, hash []byte, now time.Time) error
	// SetEmail changes the address at once, without a confirmation; an empty one clears it. The new
	// address is unconfirmed, the same address keeps its state. It removes the account's confirm
	// tokens, and its reset tokens as ConfirmEmail does. It applies only while passwordHash is
	// the stored hash (otherwise ErrNotFound); ErrEmailTaken changes nothing.
	SetEmail(ctx context.Context, userID, passwordHash, email string) error

	// CreateSession stores s for userID under the SHA-256 of its token.
	CreateSession(ctx context.Context, userID string, s Session, tokenHash []byte) error
	// CreatePasswordSession is CreateSession for a sign-in by password: it stores the session
	// only while passwordHash, the hash that was verified, is still the user's stored one, decided
	// in the statement that inserts it. Otherwise (the password was changed or reset meanwhile, or
	// the user is gone) it is ErrNotFound and no session exists.
	CreatePasswordSession(ctx context.Context, userID string, s Session, tokenHash []byte, passwordHash string) error
	// CreatePasskeySession is CreateSession for a sign-in by passkey: it stores the session only
	// while the user still has the passkey with the id passkeyID, decided in the statement that
	// inserts it. Otherwise (the passkey or the account was deleted meanwhile) it is ErrNotFound.
	CreatePasskeySession(ctx context.Context, userID string, s Session, tokenHash []byte, passkeyID string) error
	// CreateIdentitySession is CreateSession for a sign-in through an OIDC provider: it stores the
	// session only while the user still has that identity, decided in the statement that inserts
	// it. Otherwise (the account was deleted meanwhile) it is ErrNotFound.
	CreateIdentitySession(ctx context.Context, userID string, s Session, tokenHash []byte, issuer, subject string) error
	// SessionUser returns the session and its user, whether or not the session has expired:
	// that is for the caller to decide.
	SessionUser(ctx context.Context, tokenHash []byte) (Session, User, error)
	TouchSession(ctx context.Context, id string, lastSeen, expiresAt time.Time) error
	// Sessions lists a user's sessions, newest use first.
	Sessions(ctx context.Context, userID string) ([]Session, error)
	// DeleteSession ends one session of userID; another user's id is ErrNotFound.
	DeleteSession(ctx context.Context, userID, id string) error
	DeleteSessionsExcept(ctx context.Context, userID, keepID string) error
	DeleteExpired(ctx context.Context, now time.Time) error

	// AddPasskey stores a passkey for userID. It applies only while passwordHash, the hash that was
	// verified, is still the stored one (otherwise ErrNotFound) and the user has fewer than
	// MaxPasskeys (otherwise ErrTooManyPasskeys), both decided in the statement that inserts it.
	// A credential id that any account has already is ErrTaken.
	AddPasskey(ctx context.Context, userID, passwordHash string, p StoredPasskey) error
	// Passkeys lists a user's passkeys, oldest first.
	Passkeys(ctx context.Context, userID string) ([]Passkey, error)
	// PasskeyCredentials is Passkeys with the credentials, for a ceremony.
	PasskeyCredentials(ctx context.Context, userID string) ([]StoredPasskey, error)
	// UpdatePasskey stores what a sign-in changed in the credential, and when it happened.
	UpdatePasskey(ctx context.Context, id string, credential []byte, lastUsed time.Time) error
	// DeletePasskey deletes one passkey of userID; another user's id is ErrNotFound.
	DeletePasskey(ctx context.Context, userID, id string) error

	// CreateInvite stores inv under the SHA-256 of its token. A setup invite (inv.Setup) first
	// deletes the unused setup invites before it, so only the newest link works.
	CreateInvite(ctx context.Context, inv Invite, tokenHash []byte) error
	// Invites lists the invites that are not setup links, newest first, used ones included.
	Invites(ctx context.Context) ([]Invite, error)
	// InviteByHash returns the invite whether or not it is used or expired: that is for the caller to decide.
	InviteByHash(ctx context.Context, tokenHash []byte) (Invite, error)
	// RevokeInvite deletes an unused invite. A used one stays as a record and gives ErrUsed;
	// setup links cannot be revoked by id.
	RevokeInvite(ctx context.Context, id string) error
	// Register creates the user, and with inviteHash spends that invite, in one transaction. The
	// invite decides the role (u.Role is ignored then, unless u.FixedRole) and u.CreatedAt is the time of use.
	// An invite for an admin that somebody made (inv.CreatedBy) can be spent only while that person is
	// an admin, or a removed admin could come back with it. This too is decided in the transaction.
	// A setup link can be spent only while no admin can sign in by one of ways.
	// ErrUsed means the invite could not be spent (one of these two, used, expired or unknown);
	// ErrUsernameTaken, ErrEmailTaken and ErrIdentityTaken leave the invite unspent.
	// A nil inviteHash registers without one.
	Register(ctx context.Context, u NewUser, inviteHash []byte, ways SignInWays) (User, error)
}
