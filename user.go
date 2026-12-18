package foxauth

import (
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Identifier is what a person types, besides the password, to sign in.
type Identifier string

const (
	ByUsername Identifier = "username" // an email address is optional then
	ByEmail    Identifier = "email"    // accounts have no username then
)

// Registration says who may create an account.
type Registration string

const (
	Open       Registration = "open"   // anybody
	InviteOnly Registration = "invite" // whoever has an invite
	Closed     Registration = "closed" // nobody but the first admin, see SetupLink
)

// Role is what an account may do inside the service.
type Role string

const (
	RoleUser  Role = "user"
	RoleAdmin Role = "admin" // may use the /admin routes and what RequireAdmin guards
)

// User is an account. Username or email may be empty, depending on Config.Identifier; an account
// that signs in through an OIDC provider may have neither.
// Accounts are never matched or merged by either of them.
type User struct {
	ID, Username, Email, DisplayName string
	EmailConfirmed, HasPassword      bool
	Role                             Role
	CreatedAt                        time.Time
}

// NewUser is a user to be stored. An empty PasswordHash means the account has no password
// (it signs in through an OIDC provider).
type NewUser struct {
	User
	PasswordHash string
	// Issuer and Subject name the person at an OIDC provider. Both empty: no such identity;
	// only one of them is an error.
	Issuer, Subject string
	// FixedRole keeps User.Role even when the account is made with an invite: the provider has
	// decided the role then, and its word counts for more than the invite's.
	FixedRole bool
}

// What a username or an address is refused for, see normalizeUsername and normalizeEmail.
var (
	ErrInvalidUsername = errors.New("foxauth: invalid username")
	ErrInvalidEmail    = errors.New("foxauth: invalid email")
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

// isASCII is checked before lower-casing: Unicode case folding maps some other
// characters onto ASCII letters (the Kelvin sign K becomes "k", a dotted capital
// İ becomes "i"), which would let a look-alike name take over a real one.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// normalizeUsername lower-cases and trims a username and checks its shape.
func normalizeUsername(s string) (string, error) {
	if !isASCII(s) {
		return "", ErrInvalidUsername
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if !usernamePattern.MatchString(s) {
		return "", ErrInvalidUsername
	}
	return s, nil
}

// normalizeEmail lower-cases and trims an address. Only a bare address is
// accepted: "Name <a@b>" is a different thing from what a sign-up form asks for.
func normalizeEmail(s string) (string, error) {
	if !isASCII(s) { // see isASCII
		return "", ErrInvalidEmail
	}
	s = strings.TrimSpace(s)
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Name != "" || addr.Address != s || len(s) > 254 {
		return "", ErrInvalidEmail
	}
	return strings.ToLower(s), nil
}
