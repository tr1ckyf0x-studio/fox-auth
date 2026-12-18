package sqlite

import (
	"context"
	"fmt"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// UserByIdentity finds the account of a person at an OIDC provider.
func (s *Store) UserByIdentity(ctx context.Context, issuer, subject string) (foxauth.User, error) {
	return s.userWhere(ctx, `id = (SELECT user_id FROM auth_identities WHERE issuer = ? AND subject = ?)`, issuer, subject)
}

// insertIdentity runs in the transaction that creates the account, after the account itself, which
// the row refers to.
func insertIdentity(ctx context.Context, q queryer, n foxauth.NewUser) error {
	_, err := q.ExecContext(ctx, `INSERT INTO auth_identities (issuer, subject, user_id) VALUES (?, ?, ?)`, n.Issuer, n.Subject, n.ID)
	if err == nil {
		return nil
	}
	if identityTaken(ctx, q, n) {
		return foxauth.ErrIdentityTaken
	}
	return fmt.Errorf("foxauth/sqlite: insert identity: %w", err)
}

func identityTaken(ctx context.Context, q queryer, n foxauth.NewUser) bool {
	var taken bool
	err := q.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM auth_identities WHERE issuer = ? AND subject = ?)`, n.Issuer, n.Subject).Scan(&taken)
	return err == nil && taken
}

// CreateIdentitySession stores the session only while the account still has the identity.
func (s *Store) CreateIdentitySession(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte, issuer, subject string) error {
	return s.insertSessionWhile(ctx, userID, sess, tokenHash,
		`SELECT 1 FROM auth_identities WHERE user_id = ? AND issuer = ? AND subject = ?`, userID, issuer, subject)
}
