package sqlite

import (
	"context"
	"fmt"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// AddPasskey checks the password hash and counts the passkeys in the INSERT itself, so neither a
// reset nor another registration can fall between the checks and the insert. Like CreateUser it
// asks for the reason only after a failure.
func (s *Store) AddPasskey(ctx context.Context, userID, passwordHash string, p foxauth.StoredPasskey) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_passkeys (id, user_id, credential_id, credential, name, created_at)
		 SELECT ?, id, ?, ?, ?, ? FROM auth_users WHERE id = ? AND password_hash = ?
		 AND (SELECT COUNT(*) FROM auth_passkeys WHERE user_id = auth_users.id) < ?`,
		p.ID, p.CredentialID, p.Credential, p.Name, p.CreatedAt.Unix(), userID, passwordHash, foxauth.MaxPasskeys)
	if err != nil {
		if known, lookErr := s.exists(ctx, `SELECT 1 FROM auth_passkeys WHERE credential_id = ?`, p.CredentialID); lookErr == nil && known {
			return foxauth.ErrTaken
		}
		return fmt.Errorf("foxauth/sqlite: insert passkey: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	sameHash, err := s.exists(ctx, `SELECT 1 FROM auth_users WHERE id = ? AND password_hash = ?`, userID, passwordHash)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert passkey: %w", err)
	}
	if sameHash {
		return foxauth.ErrTooManyPasskeys
	}
	return foxauth.ErrNotFound
}

func (s *Store) exists(ctx context.Context, query string, args ...any) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (`+query+`)`, args...).Scan(&found)
	return found, err
}

func (s *Store) PasskeyCredentials(ctx context.Context, userID string) ([]foxauth.StoredPasskey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, created_at, last_used, credential_id, credential
		 FROM auth_passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list passkeys: %w", err)
	}
	defer rows.Close()
	var list []foxauth.StoredPasskey
	for rows.Next() {
		var p foxauth.StoredPasskey
		var createdAt, lastUsed int64
		if err := rows.Scan(&p.ID, &p.Name, &createdAt, &lastUsed, &p.CredentialID, &p.Credential); err != nil {
			return nil, fmt.Errorf("foxauth/sqlite: scan passkey: %w", err)
		}
		p.CreatedAt = time.Unix(createdAt, 0)
		if lastUsed != 0 { // a passkey never used has the zero time, not the epoch
			p.LastUsed = time.Unix(lastUsed, 0)
		}
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list passkeys: %w", err)
	}
	return list, nil
}

func (s *Store) Passkeys(ctx context.Context, userID string) ([]foxauth.Passkey, error) {
	stored, err := s.PasskeyCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	list := make([]foxauth.Passkey, len(stored))
	for i, p := range stored {
		list[i] = p.Passkey
	}
	return list, nil
}

func (s *Store) UpdatePasskey(ctx context.Context, id string, credential []byte, lastUsed time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE auth_passkeys SET credential = ?, last_used = ? WHERE id = ?`,
		credential, lastUsed.Unix(), id)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: update passkey: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}

func (s *Store) DeletePasskey(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_passkeys WHERE user_id = ? AND id = ?`, userID, id)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: delete passkey: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}

// CreatePasskeySession looks for the passkey in the INSERT itself, as CreatePasswordSession does
// for the password hash.
func (s *Store) CreatePasskeySession(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte, passkeyID string) error {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions (id, user_id, token_hash, user_agent, created_at, last_seen, expires_at)
		 SELECT ?, user_id, ?, ?, ?, ?, ? FROM auth_passkeys WHERE user_id = ? AND id = ?`,
		sess.ID, tokenHash, sess.UserAgent, sess.CreatedAt.Unix(), sess.LastSeen.Unix(), sess.ExpiresAt.Unix(), userID, passkeyID)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert session: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}
