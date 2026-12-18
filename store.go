package foxauth

import (
	"context"
	"errors"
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
	Users(ctx context.Context) ([]User, error)
	DeleteUser(ctx context.Context, id string) error
	CountAdmins(ctx context.Context) (int, error)
}
