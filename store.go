package foxauth

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("foxauth: not found")
	ErrTaken    = errors.New("foxauth: already taken") // a unique value (username, email) is in use
	ErrUsed     = errors.New("foxauth: already used")  // a one-time secret was spent
)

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
}
