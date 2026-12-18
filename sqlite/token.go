package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// CreateToken deletes first, so the transaction holds the write lock from its start.
func (s *Store) CreateToken(ctx context.Context, kind string, hash []byte, userID string, data []byte, expires time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: create token: %w", err)
	}
	defer tx.Rollback()
	if userID != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_tokens WHERE user_id = ? AND kind = ?`, userID, kind); err != nil {
			return fmt.Errorf("foxauth/sqlite: replace older tokens: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_tokens (token_hash, kind, user_id, data, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hash, kind, userID, data, expires.Unix()); err != nil {
		return fmt.Errorf("foxauth/sqlite: insert token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: create token: %w", err)
	}
	return nil
}

// TakeToken spends a token in one DELETE ... RETURNING, so it can be spent only once.
func (s *Store) TakeToken(ctx context.Context, kind string, hash []byte, now time.Time) (string, []byte, error) {
	var userID string
	var data []byte
	err := s.db.QueryRowContext(ctx,
		`DELETE FROM auth_tokens WHERE kind = ? AND token_hash = ? AND expires_at > ? RETURNING user_id, data`,
		kind, hash, now.Unix()).Scan(&userID, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, foxauth.ErrUsed
	}
	if err != nil {
		return "", nil, fmt.Errorf("foxauth/sqlite: take token: %w", err)
	}
	if len(data) == 0 {
		data = nil
	}
	return userID, data, nil
}
