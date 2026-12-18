package foxauth

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("foxauth: not found")
	ErrTaken    = errors.New("foxauth: already taken") // a unique value (username, email) is in use
	// ErrUsed means a one-time secret cannot be spent: it was spent before, has expired or is unknown.
	ErrUsed = errors.New("foxauth: already used")

	// ErrOnRegister wraps what the service's OnRegister hook returned, so that an error of the
	// hook is never taken for the store's own answer, whatever it wraps.
	ErrOnRegister = errors.New("foxauth: OnRegister failed")

	// ErrUsernameTaken and ErrEmailTaken say which value it was; both are also ErrTaken.
	ErrUsernameTaken error = takenError{"foxauth: username is already taken"}
	ErrEmailTaken    error = takenError{"foxauth: email is already taken"}
)

type takenError struct{ msg string }

func (e takenError) Error() string        { return e.msg }
func (e takenError) Is(target error) bool { return target == ErrTaken }

// Store keeps everything the library remembers. Package sqlite implements it.
// Every lookup that finds nothing returns ErrNotFound.
type Store interface {
	CreateUser(ctx context.Context, u NewUser) (User, error)
	UserByID(ctx context.Context, id string) (User, error)
	UserByUsername(ctx context.Context, username string) (User, error)
	UserByEmail(ctx context.Context, email string) (User, error)
	// PasswordHash is empty for an account without a password.
	PasswordHash(ctx context.Context, userID string) (string, error)
	// SetPasswordHash replaces the hash of an existing user; an unknown id is ErrNotFound.
	SetPasswordHash(ctx context.Context, userID, hash string) error
	// ReplacePasswordHash swaps old for new only while the user still has old, so a password
	// changed meanwhile is not undone. ErrNotFound means the hash is no longer old (or no such user).
	ReplacePasswordHash(ctx context.Context, userID, old, new string) error
	Users(ctx context.Context) ([]User, error)
	DeleteUser(ctx context.Context, id string) error
	CountAdmins(ctx context.Context) (int, error)
	SetRole(ctx context.Context, userID string, role Role) error

	// CreateSession stores s for userID under the SHA-256 of its token.
	CreateSession(ctx context.Context, userID string, s Session, tokenHash []byte) error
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
	// invite decides the role (u.Role is ignored then) and u.CreatedAt is the time of use.
	// ErrUsed means the invite could not be spent (used, expired, unknown, or a setup link
	// after an admin exists); ErrUsernameTaken and ErrEmailTaken leave the invite unspent.
	// A nil inviteHash registers without one.
	Register(ctx context.Context, u NewUser, inviteHash []byte) (User, error)
}
