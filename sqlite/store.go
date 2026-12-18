// Package sqlite stores foxauth's data in a SQLite database the service already owns.
// It imports no driver: the service opens the *sql.DB with whichever one it uses.
//
// The library never touches PRAGMA user_version, which services use to count their own
// migrations; its own version lives in the table auth_schema.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// Options tune the store.
type Options struct {
	// OnRegister runs in the transaction that creates the account, so the service can store what the invite grants.
	OnRegister func(ctx context.Context, tx *sql.Tx, u foxauth.User, inviteData json.RawMessage) error
}

// Store implements foxauth.Store.
type Store struct {
	db   *sql.DB
	opts Options
}

var _ foxauth.Store = (*Store)(nil)

// New applies the migrations that are missing and returns the store.
func New(ctx context.Context, db *sql.DB, opts Options) (*Store, error) {
	if err := migrate(ctx, db); err != nil {
		return nil, err
	}
	return &Store{db: db, opts: opts}, nil
}

// migrate runs every missing migration in one transaction, so a failure leaves the
// database as it was.
func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: begin migration: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS auth_schema (version INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("foxauth/sqlite: create auth_schema: %w", err)
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM auth_schema`).Scan(&current); err != nil {
		return fmt.Errorf("foxauth/sqlite: read schema version: %w", err)
	}
	if current > len(migrations) {
		return fmt.Errorf("foxauth/sqlite: database is at schema version %d, this library knows %d", current, len(migrations))
	}
	for i := current; i < len(migrations); i++ {
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			return fmt.Errorf("foxauth/sqlite: migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_schema (version) VALUES (?)`, i+1); err != nil {
			return fmt.Errorf("foxauth/sqlite: record migration %d: %w", i+1, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: commit migration: %w", err)
	}
	return nil
}

const userColumns = `id, username, email, display_name, email_confirmed, password_hash <> '', role, created_at`

type scanner interface{ Scan(dest ...any) error }

// userRow is the destination of userColumns, whether the user is read alone or joined to a session.
type userRow struct {
	u         foxauth.User
	role      string
	createdAt int64
}

func (r *userRow) dest() []any {
	u := &r.u
	return []any{&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.EmailConfirmed, &u.HasPassword, &r.role, &r.createdAt}
}

func (r *userRow) user() foxauth.User {
	u := r.u
	u.Role = foxauth.Role(r.role)
	u.CreatedAt = time.Unix(r.createdAt, 0)
	return u
}

func scanUser(row scanner) (foxauth.User, error) {
	var r userRow
	err := row.Scan(r.dest()...)
	if errors.Is(err, sql.ErrNoRows) {
		return foxauth.User{}, foxauth.ErrNotFound
	}
	if err != nil {
		return foxauth.User{}, err
	}
	return r.user(), nil
}

func (s *Store) userWhere(ctx context.Context, where string, args ...any) (foxauth.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM auth_users WHERE `+where, args...))
	if err != nil && !errors.Is(err, foxauth.ErrNotFound) {
		return foxauth.User{}, fmt.Errorf("foxauth/sqlite: find user: %w", err)
	}
	return u, err
}

// queryer is what *sql.DB and *sql.Tx share, so one piece of code serves both.
type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// CreateUser inserts first and only then asks why it failed: this package knows no
// driver, so it cannot read the driver's error, but a failed insert followed by
// finding the username or email in the table means that value was taken. That holds
// whatever transaction mode the service's DSN uses.
func (s *Store) CreateUser(ctx context.Context, n foxauth.NewUser) (foxauth.User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return foxauth.User{}, fmt.Errorf("foxauth/sqlite: create user: %w", err)
	}
	defer tx.Rollback()
	u, err := insertUser(ctx, tx, n)
	if err != nil {
		return foxauth.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return foxauth.User{}, fmt.Errorf("foxauth/sqlite: create user: %w", err)
	}
	return u, nil
}

// insertUser needs a transaction: an address it took from another account must go back there if
// the insert fails.
func insertUser(ctx context.Context, q *sql.Tx, n foxauth.NewUser) (foxauth.User, error) {
	if (n.Issuer == "") != (n.Subject == "") {
		return foxauth.User{}, errors.New("foxauth/sqlite: insert user: Issuer and Subject must be given together")
	}
	if n.EmailConfirmed {
		if err := releaseUnconfirmed(ctx, q, n.Email, n.ID); err != nil {
			return foxauth.User{}, err
		}
	}
	_, err := q.ExecContext(ctx,
		`INSERT INTO auth_users (id, username, email, display_name, email_confirmed, password_hash, role, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Username, n.Email, n.DisplayName, n.EmailConfirmed, n.PasswordHash, string(n.Role), n.CreatedAt.Unix())
	if err != nil {
		if taken := whichTaken(ctx, q, n); taken != nil {
			return foxauth.User{}, taken
		}
		return foxauth.User{}, fmt.Errorf("foxauth/sqlite: insert user: %w", err)
	}
	if n.Issuer != "" {
		if err := insertIdentity(ctx, q, n); err != nil {
			return foxauth.User{}, err
		}
	}

	u := n.User
	u.HasPassword = n.PasswordHash != ""
	u.CreatedAt = time.Unix(u.CreatedAt.Unix(), 0) // the store keeps whole seconds
	return u, nil
}

// whichTaken says which of the new user's identity, username and email another account already
// holds (the first of them in this order), or nil when none.
func whichTaken(ctx context.Context, q queryer, n foxauth.NewUser) error {
	if identityTaken(ctx, q, n) {
		return foxauth.ErrIdentityTaken
	}
	for _, c := range []struct {
		column, value string
		err           error
	}{{"username", n.Username, foxauth.ErrUsernameTaken}, {"email", n.Email, foxauth.ErrEmailTaken}} {
		if c.value == "" {
			continue
		}
		var taken bool
		query := `SELECT EXISTS (SELECT 1 FROM auth_users WHERE ` + c.column + ` = ?)`
		if err := q.QueryRowContext(ctx, query, c.value).Scan(&taken); err == nil && taken {
			return c.err
		}
	}
	return nil
}

// UserByID finds a user by the library's own id.
func (s *Store) UserByID(ctx context.Context, id string) (foxauth.User, error) {
	return s.userWhere(ctx, `id = ?`, id)
}

// UserByUsername compares exactly: the caller has normalised the name.
func (s *Store) UserByUsername(ctx context.Context, username string) (foxauth.User, error) {
	if username == "" { // empty means "not set", never a match
		return foxauth.User{}, foxauth.ErrNotFound
	}
	return s.userWhere(ctx, `username = ?`, username)
}

// UserByEmail compares exactly and finds unconfirmed addresses too.
func (s *Store) UserByEmail(ctx context.Context, email string) (foxauth.User, error) {
	if email == "" {
		return foxauth.User{}, foxauth.ErrNotFound
	}
	return s.userWhere(ctx, `email = ?`, email)
}

// PasswordHash is empty for an account without a password.
func (s *Store) PasswordHash(ctx context.Context, userID string) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM auth_users WHERE id = ?`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", foxauth.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("foxauth/sqlite: read password hash: %w", err)
	}
	return hash, nil
}

// ChangePassword writes first (the update), so the transaction holds the write lock from its
// start and needs no immediate mode from the service's DSN.
func (s *Store) ChangePassword(ctx context.Context, userID, oldHash, newHash, keepSessionID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: change password: %w", err)
	}
	defer tx.Rollback()
	query, args := `UPDATE auth_users SET password_hash = ? WHERE id = ?`, []any{newHash, userID}
	if oldHash != "" {
		query, args = query+` AND password_hash = ?`, append(args, oldHash)
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: set password hash: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ? AND id <> ?`, userID, keepSessionID); err != nil {
		return fmt.Errorf("foxauth/sqlite: end sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_tokens WHERE user_id = ? AND kind IN ('reset', 'confirm')`, userID); err != nil {
		return fmt.Errorf("foxauth/sqlite: end outstanding links: %w", err)
	}
	if oldHash == "" { // a reset, see foxauth.Store
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_passkeys WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("foxauth/sqlite: delete passkeys: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: change password: %w", err)
	}
	return nil
}

// ReplacePasswordHash changes the hash only while it is still old, decided in the UPDATE itself.
func (s *Store) ReplacePasswordHash(ctx context.Context, userID, old, new string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE auth_users SET password_hash = ? WHERE id = ? AND password_hash = ?`, new, userID, old)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: replace password hash: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}

// Users lists everybody, the oldest account first.
func (s *Store) Users(ctx context.Context) ([]foxauth.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM auth_users ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list users: %w", err)
	}
	defer rows.Close()
	var users []foxauth.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("foxauth/sqlite: scan user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list users: %w", err)
	}
	return users, nil
}

// lastAdminGuard is true for a user who is an admin and the only one. It sits inside the
// statement that changes the user, so the check and the change cannot be split by another
// writer, whatever transaction mode the service's DSN uses.
const lastAdminGuard = `(role = 'admin' AND (SELECT COUNT(*) FROM auth_users WHERE role = 'admin') <= 1)`

// DeleteUser removes the sessions, passkeys, identities and tokens itself, in the same transaction: the service's DSN
// may have foreign keys off, and then the cascade would never run. Those deletes come first, so
// the transaction takes the write lock at once; a refused delete rolls them back.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, id); err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user's sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_passkeys WHERE user_id = ?`, id); err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user's passkeys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_identities WHERE user_id = ?`, id); err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user's identities: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_tokens WHERE user_id = ?`, id); err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user's tokens: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_users WHERE id = ? AND NOT `+lastAdminGuard, id)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user: %w", err)
	}
	if n == 0 {
		return whyNotChanged(ctx, tx, id)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: delete user: %w", err)
	}
	return nil
}

// whyNotChanged tells a user who is not there from one the last-admin guard held back.
func whyNotChanged(ctx context.Context, q queryer, id string) error {
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM auth_users WHERE id = ?)`, id).Scan(&exists); err != nil {
		return fmt.Errorf("foxauth/sqlite: find user: %w", err)
	}
	if exists {
		return foxauth.ErrLastAdmin
	}
	return foxauth.ErrNotFound
}

// SetRole refuses to demote the last admin, see lastAdminGuard.
func (s *Store) SetRole(ctx context.Context, userID string, role foxauth.Role) error {
	// Only a change away from admin can empty the admin list.
	guard := ``
	if role != foxauth.RoleAdmin {
		guard = ` AND NOT ` + lastAdminGuard
	}
	res, err := s.db.ExecContext(ctx, `UPDATE auth_users SET role = ? WHERE id = ?`+guard, string(role), userID)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: set role: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return whyNotChanged(ctx, s.db, userID)
	}
	return nil
}

// SyncRole is SetRole without the guard, for roles an identity provider decides.
func (s *Store) SyncRole(ctx context.Context, userID string, role foxauth.Role) error {
	res, err := s.db.ExecContext(ctx, `UPDATE auth_users SET role = ? WHERE id = ?`, string(role), userID)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: sync role: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}

// ShutOut ends all the user's sessions and, if demote, the admin role.
func (s *Store) ShutOut(ctx context.Context, userID string, demote bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: shut out: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("foxauth/sqlite: end sessions: %w", err)
	}
	if demote {
		if _, err := tx.ExecContext(ctx, `UPDATE auth_users SET role = ? WHERE id = ?`, string(foxauth.RoleUser), userID); err != nil {
			return fmt.Errorf("foxauth/sqlite: demote: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: shut out: %w", err)
	}
	return nil
}

// CountAdmins counts every admin, also those who cannot sign in now.
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	return countAdmins(ctx, s.db, `TRUE`)
}

// CountAbleAdmins is how SetupLink knows whether the service needs a setup link.
func (s *Store) CountAbleAdmins(ctx context.Context, ways foxauth.SignInWays) (int, error) {
	return countAbleAdmins(ctx, s.db, ways)
}

func countAbleAdmins(ctx context.Context, q queryer, ways foxauth.SignInWays) (int, error) {
	login := `username`
	if ways.Identifier == foxauth.ByEmail {
		login = `email`
	}
	return countAdmins(ctx, q, `(password_hash <> '' AND `+login+` <> ''
		OR id IN (SELECT user_id FROM auth_identities WHERE issuer = ?))`, ways.Issuer)
}

func countAdmins(ctx context.Context, q queryer, where string, args ...any) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_users WHERE role = 'admin' AND `+where, args...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("foxauth/sqlite: count admins: %w", err)
	}
	return n, nil
}

// prefixed puts a table alias before each column of a comma-separated list, for joins.
func prefixed(alias, columns string) string {
	parts := strings.Split(columns, ", ")
	for i := range parts {
		parts[i] = alias + parts[i]
	}
	return strings.Join(parts, ", ")
}
