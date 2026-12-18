package foxauth

import "time"

// Identifier is what a person types, besides the password, to sign in.
type Identifier string

const (
	ByUsername Identifier = "username"
	ByEmail    Identifier = "email"
)

// Registration says who may create an account.
type Registration string

const (
	Open       Registration = "open"
	InviteOnly Registration = "invite"
	Closed     Registration = "closed"
)

// Role is what an account may do inside the service.
type Role string

const (
	RoleUser  Role = "user"
	RoleAdmin Role = "admin"
)

// User is an account. Username or email may be empty, depending on Config.Identifier.
// Accounts are never matched or merged by either of them.
type User struct {
	ID, Username, Email, DisplayName string
	EmailConfirmed, HasPassword      bool
	Role                             Role
	CreatedAt                        time.Time
}

// NewUser is a user to be stored. An empty PasswordHash means the account has no password
// (it signs in by passkey or OIDC).
type NewUser struct {
	User
	PasswordHash string
}
