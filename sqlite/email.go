package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// Every transaction here starts with a write, so it holds the write lock from its start and
// needs no immediate mode from the service's DSN (see Register).

// CreateEmailToken inserts only while the verified hash is still the stored one. If it is not, the
// older tokens stay: the rollback brings them back.
func (s *Store) CreateEmailToken(ctx context.Context, hash []byte, userID, passwordHash, email string, expires time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: create email token: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_tokens WHERE user_id = ? AND kind = 'confirm'`, userID); err != nil {
		return fmt.Errorf("foxauth/sqlite: replace older email token: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO auth_tokens (token_hash, kind, user_id, data, expires_at)
		 SELECT ?, 'confirm', id, ?, ? FROM auth_users WHERE id = ? AND password_hash = ?`,
		hash, []byte(email), expires.Unix(), userID, passwordHash)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert email token: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: create email token: %w", err)
	}
	return nil
}

// DropOtherEmailTokens ends the links that would give the account any other address.
func (s *Store) DropOtherEmailTokens(ctx context.Context, userID, email string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM auth_tokens WHERE user_id = ? AND kind = 'confirm' AND data <> ?`, userID, []byte(email))
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: drop older email token: %w", err)
	}
	return nil
}

// CreateResetTokenByEmail finds the account in the INSERT itself, so the address is still its own
// at the moment the token appears.
func (s *Store) CreateResetTokenByEmail(ctx context.Context, hash []byte, email string, expires time.Time) error {
	if email == "" { // empty means "not set", never a match
		return foxauth.ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: create reset token: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_tokens WHERE kind = 'reset' AND user_id = (SELECT id FROM auth_users WHERE email = ?)`, email); err != nil {
		return fmt.Errorf("foxauth/sqlite: replace older reset token: %w", err)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO auth_tokens (token_hash, kind, user_id, expires_at)
		 SELECT ?, 'reset', id, ? FROM auth_users WHERE email = ? AND email_confirmed = 1 AND password_hash <> ''`,
		hash, expires.Unix(), email)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert reset token: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: create reset token: %w", err)
	}
	return nil
}

// ConfirmEmail spends the token and changes the address together, or does neither.
func (s *Store) ConfirmEmail(ctx context.Context, hash []byte, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: confirm email: %w", err)
	}
	defer tx.Rollback()
	var userID, email string
	err = tx.QueryRowContext(ctx,
		`DELETE FROM auth_tokens WHERE kind = 'confirm' AND token_hash = ? AND user_id <> '' AND expires_at > ?
		 RETURNING user_id, data`, hash, now.Unix()).Scan(&userID, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return foxauth.ErrUsed
	}
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: take email token: %w", err)
	}
	if err := releaseUnconfirmed(ctx, tx, email, userID); err != nil {
		return err
	}
	err = changeEmail(ctx, tx, userID, email,
		`UPDATE auth_users SET email = ?, email_confirmed = 1 WHERE id = ?`, email, userID)
	if errors.Is(err, foxauth.ErrNotFound) { // the account is gone, so its link means nothing
		return foxauth.ErrUsed
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: confirm email: %w", err)
	}
	return nil
}

// SetEmail changes the address without a confirmation, for a service that sends no letters.
func (s *Store) SetEmail(ctx context.Context, userID, passwordHash, email string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: set email: %w", err)
	}
	defer tx.Rollback()
	// A letter still under way must not bring back the address it was sent to.
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_tokens WHERE user_id = ? AND kind = 'confirm'`, userID); err != nil {
		return fmt.Errorf("foxauth/sqlite: end email tokens: %w", err)
	}
	// On the right-hand side, email is the value before the update.
	err = changeEmail(ctx, tx, userID, email,
		`UPDATE auth_users SET email = ?, email_confirmed = (email_confirmed AND email = ?) WHERE id = ? AND password_hash = ?`,
		email, email, userID, passwordHash)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: set email: %w", err)
	}
	return nil
}

// releaseUnconfirmed takes the address from an account that never confirmed it, because userID has
// just proved to own it. A confirmed holder keeps it, and then the unique index refuses userID.
func releaseUnconfirmed(ctx context.Context, tx *sql.Tx, email, userID string) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE auth_users SET email = '' WHERE email = ? AND email <> '' AND email_confirmed = 0 AND id <> ?`, email, userID)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: release unconfirmed email: %w", err)
	}
	return nil
}

// changeEmail runs update, which gives userID the address email. A different address also ends
// the reset links, which went to the old one. ErrNotFound means update matched nobody.
func changeEmail(ctx context.Context, tx *sql.Tx, userID, email, update string, args ...any) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_tokens WHERE user_id = ? AND kind = 'reset'
		 AND NOT EXISTS (SELECT 1 FROM auth_users WHERE id = ? AND email = ?)`, userID, userID, email); err != nil {
		return fmt.Errorf("foxauth/sqlite: end reset links: %w", err)
	}
	res, err := tx.ExecContext(ctx, update, args...)
	if err != nil {
		if taken := whichTaken(ctx, tx, foxauth.NewUser{User: foxauth.User{Email: email}}); taken != nil {
			return taken
		}
		return fmt.Errorf("foxauth/sqlite: set email: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}
