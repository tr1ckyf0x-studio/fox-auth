package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

const inviteColumns = `id, note, role, data, setup, created_by, used_by, created_at, expires_at, used_at`

func scanInvite(row scanner) (foxauth.Invite, error) {
	var (
		inv                          foxauth.Invite
		role, data                   string
		createdAt, expiresAt, usedAt int64
	)
	err := row.Scan(&inv.ID, &inv.Note, &role, &data, &inv.Setup, &inv.CreatedBy, &inv.UsedBy, &createdAt, &expiresAt, &usedAt)
	if err != nil {
		return foxauth.Invite{}, err
	}
	inv.Role = foxauth.Role(role)
	if data != "" {
		inv.Data = json.RawMessage(data)
	}
	inv.CreatedAt, inv.ExpiresAt = time.Unix(createdAt, 0), time.Unix(expiresAt, 0)
	if usedAt != 0 { // an unused invite has the zero time, not the epoch
		inv.UsedAt = time.Unix(usedAt, 0)
	}
	return inv, nil
}

// CreateInvite stores an invite. A setup invite first replaces the unused one before it.
func (s *Store) CreateInvite(ctx context.Context, inv foxauth.Invite, tokenHash []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: create invite: %w", err)
	}
	defer tx.Rollback()
	if inv.Setup {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_invites WHERE setup = 1 AND used_at = 0`); err != nil {
			return fmt.Errorf("foxauth/sqlite: replace setup invite: %w", err)
		}
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO auth_invites (id, token_hash, note, role, data, setup, created_by, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inv.ID, tokenHash, inv.Note, string(inv.Role), string(inv.Data), inv.Setup, inv.CreatedBy,
		inv.CreatedAt.Unix(), inv.ExpiresAt.Unix())
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: insert invite: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("foxauth/sqlite: create invite: %w", err)
	}
	return nil
}

// Invites lists the invites, the newest first, without the setup links.
func (s *Store) Invites(ctx context.Context) ([]foxauth.Invite, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+inviteColumns+` FROM auth_invites WHERE setup = 0 ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list invites: %w", err)
	}
	defer rows.Close()
	var invites []foxauth.Invite
	for rows.Next() {
		inv, err := scanInvite(rows)
		if err != nil {
			return nil, fmt.Errorf("foxauth/sqlite: scan invite: %w", err)
		}
		invites = append(invites, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("foxauth/sqlite: list invites: %w", err)
	}
	return invites, nil
}

// InviteByHash finds an invite by the SHA-256 of its secret, used and expired ones included.
func (s *Store) InviteByHash(ctx context.Context, tokenHash []byte) (foxauth.Invite, error) {
	inv, err := scanInvite(s.db.QueryRowContext(ctx, `SELECT `+inviteColumns+` FROM auth_invites WHERE token_hash = ?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return foxauth.Invite{}, foxauth.ErrNotFound
	}
	if err != nil {
		return foxauth.Invite{}, fmt.Errorf("foxauth/sqlite: find invite: %w", err)
	}
	return inv, nil
}

// RevokeInvite deletes an unused invite; a used one stays as a record of who joined by it.
func (s *Store) RevokeInvite(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_invites WHERE id = ? AND setup = 0 AND used_at = 0`, id)
	if err != nil {
		return fmt.Errorf("foxauth/sqlite: revoke invite: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	// Nothing was deleted: either there is no such invite, or it is used and stays as a record.
	var used bool
	err = s.db.QueryRowContext(ctx, `SELECT used_at <> 0 FROM auth_invites WHERE id = ? AND setup = 0`, id).Scan(&used)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return foxauth.ErrNotFound
	case err != nil:
		return fmt.Errorf("foxauth/sqlite: revoke invite: %w", err)
	}
	return foxauth.ErrUsed
}

// inviteHasItsCreator is false for an invite that grants admin and was made by somebody who is not an
// admin now. It sits inside the statement that spends the invite, so a demotion or a deletion that
// finished a moment before counts.
const inviteHasItsCreator = `(auth_invites.role <> 'admin' OR auth_invites.created_by = '' OR EXISTS (
	SELECT 1 FROM auth_users u WHERE u.id = auth_invites.created_by AND u.role = 'admin'))`

// Register creates the account and spends the invite in one transaction, with OnRegister inside it.
//
// It does not rely on the service's DSN asking for immediate transactions: the invite is
// spent by the first statement, an UPDATE, so the transaction takes the write lock at once.
// A read first would take a read snapshot, and upgrading it later fails with "database is
// locked" (SQLITE_BUSY) when another writer got in between, whatever busy_timeout says.
// The losers of a race wait for the lock, then find the invite spent.
func (s *Store) Register(ctx context.Context, n foxauth.NewUser, inviteHash []byte, ways foxauth.SignInWays) (foxauth.User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return foxauth.User{}, fmt.Errorf("foxauth/sqlite: register: %w", err)
	}
	defer tx.Rollback()

	var data json.RawMessage
	if inviteHash != nil {
		now := n.CreatedAt.Unix()
		var role, raw string
		var setup bool
		err := tx.QueryRowContext(ctx,
			`UPDATE auth_invites SET used_at = ?, used_by = ?
			 WHERE token_hash = ? AND used_at = 0 AND expires_at > ? AND `+inviteHasItsCreator+`
			 RETURNING role, data, setup`, now, n.ID, inviteHash, now).Scan(&role, &raw, &setup)
		if errors.Is(err, sql.ErrNoRows) {
			return foxauth.User{}, foxauth.ErrUsed
		}
		if err != nil {
			return foxauth.User{}, fmt.Errorf("foxauth/sqlite: spend invite: %w", err)
		}
		if setup {
			// Checked here, with the write lock held, so two setup links cannot both make an admin.
			admins, err := countAbleAdmins(ctx, tx, ways)
			if err != nil {
				return foxauth.User{}, err
			}
			if admins > 0 {
				return foxauth.User{}, foxauth.ErrUsed
			}
		}
		if !n.FixedRole {
			n.Role = foxauth.Role(role)
		}
		if raw != "" {
			data = json.RawMessage(raw)
		}
	}

	u, err := insertUser(ctx, tx, n)
	if err != nil {
		return foxauth.User{}, err
	}
	if s.opts.OnRegister != nil {
		if err := s.opts.OnRegister(ctx, tx, u, data); err != nil {
			return foxauth.User{}, fmt.Errorf("%w: %w", foxauth.ErrOnRegister, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return foxauth.User{}, fmt.Errorf("foxauth/sqlite: register: %w", err)
	}
	return u, nil
}
