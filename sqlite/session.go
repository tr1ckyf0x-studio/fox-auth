package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// CreateSession stores a session without asking how the person signed in; registration uses it.
func (s *Store) CreateSession(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions (id, user_id, token_hash, user_agent, created_at, last_seen, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, userID, tokenHash, sess.UserAgent, sess.CreatedAt.Unix(), sess.LastSeen.Unix(), sess.ExpiresAt.Unix())
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert session: %w", err)
	}
	return nil
}

// CreatePasswordSession stores the session only while the verified hash is still the stored one.
func (s *Store) CreatePasswordSession(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte, passwordHash string) error {
	return s.insertSessionWhile(ctx, userID, sess, tokenHash,
		`SELECT 1 FROM auth_users WHERE id = ? AND password_hash = ?`, userID, passwordHash)
}

// insertSessionWhile stores the session only while the query proof finds a row: what was checked at
// the sign-in must still be there. It sits in the INSERT itself, so nothing can fall between the
// check and the insert. Otherwise the error is ErrNotFound.
func (s *Store) insertSessionWhile(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte, proof string, proofArgs ...any) error {
	args := []any{sess.ID, userID, tokenHash, sess.UserAgent, sess.CreatedAt.Unix(), sess.LastSeen.Unix(), sess.ExpiresAt.Unix()}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions (id, user_id, token_hash, user_agent, created_at, last_seen, expires_at)
		 SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (`+proof+`)`, append(args, proofArgs...)...)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert session: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}

const sessionColumns = `id, user_agent, created_at, last_seen, expires_at`

// sessionRow is the destination of sessionColumns, as userRow is for users.
type sessionRow struct {
	s                            foxauth.Session
	createdAt, lastSeen, expires int64
}

func (r *sessionRow) dest() []any {
	return []any{&r.s.ID, &r.s.UserAgent, &r.createdAt, &r.lastSeen, &r.expires}
}

func (r *sessionRow) session() foxauth.Session {
	sess := r.s
	sess.CreatedAt, sess.LastSeen, sess.ExpiresAt = time.Unix(r.createdAt, 0), time.Unix(r.lastSeen, 0), time.Unix(r.expires, 0)
	return sess
}

func scanSession(row scanner) (foxauth.Session, error) {
	var r sessionRow
	if err := row.Scan(r.dest()...); err != nil {
		return foxauth.Session{}, err
	}
	return r.session(), nil
}

// SessionUser reads the session and its user in one statement, so they always agree.
func (s *Store) SessionUser(ctx context.Context, tokenHash []byte) (foxauth.Session, foxauth.User, error) {
	var sr sessionRow
	var ur userRow
	err := s.db.QueryRowContext(ctx,
		`SELECT `+prefixed("s.", sessionColumns)+`, `+prefixed("u.", userColumns)+`
		 FROM auth_sessions s JOIN auth_users u ON u.id = s.user_id
		 WHERE s.token_hash = ?`, tokenHash).Scan(append(sr.dest(), ur.dest()...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return foxauth.Session{}, foxauth.User{}, foxauth.ErrNotFound
	}
	if err != nil {
		return foxauth.Session{}, foxauth.User{}, fmt.Errorf("foxauth/sqlite: find session: %w", err)
	}
	return sr.session(), ur.user(), nil
}

// TouchSession is not an error when the session has meanwhile been deleted.
func (s *Store) TouchSession(ctx context.Context, id string, lastSeen, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE auth_sessions SET last_seen = ?, expires_at = ? WHERE id = ?`,
		lastSeen.Unix(), expiresAt.Unix(), id)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: touch session: %w", err)
	}
	return nil
}

// Sessions lists a user's sessions, the most recently used first, expired ones included.
func (s *Store) Sessions(ctx context.Context, userID string) ([]foxauth.Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+sessionColumns+` FROM auth_sessions WHERE user_id = ? ORDER BY last_seen DESC, created_at DESC, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list sessions: %w", err)
	}
	defer rows.Close()
	var list []foxauth.Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("foxauth/sqlite: scan session: %w", err)
		}
		list = append(list, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list sessions: %w", err)
	}
	return list, nil
}

// DeleteSession needs the owner's id as well, so nobody can end another person's session.
func (s *Store) DeleteSession(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ? AND id = ?`, userID, id)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: delete session: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return foxauth.ErrNotFound
	}
	return nil
}

// DeleteSessionsExcept ends all the user's sessions but one.
func (s *Store) DeleteSessionsExcept(ctx context.Context, userID, keepID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ? AND id <> ?`, userID, keepID); err != nil {
		return fmt.Errorf("foxauth/sqlite: delete other sessions: %w", err)
	}
	return nil
}

// DeleteExpired removes expired sessions and tokens.
func (s *Store) DeleteExpired(ctx context.Context, now time.Time) error {
	for _, table := range []string{"auth_sessions", "auth_tokens"} {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE expires_at <= ?`, now.Unix()); err != nil {
			return fmt.Errorf("foxauth/sqlite: delete expired from %s: %w", table, err)
		}
	}
	return nil
}
