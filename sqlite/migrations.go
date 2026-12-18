package sqlite

// migrations is applied in order; the index plus one is the version stored in auth_schema.
// A released migration is never edited: add a new one instead.
var migrations = []string{
	// 1: users.
	// An empty username or email means "not set" (the service signs in by only one of them),
	// so the unique indexes skip empty values. Comparison is exact: the service normalises identifiers before they reach the store.
	`CREATE TABLE auth_users (
		id              TEXT PRIMARY KEY,
		username        TEXT NOT NULL DEFAULT '',
		email           TEXT NOT NULL DEFAULT '',
		display_name    TEXT NOT NULL DEFAULT '',
		email_confirmed INTEGER NOT NULL DEFAULT 0,
		password_hash   TEXT NOT NULL DEFAULT '',
		role            TEXT NOT NULL,
		created_at      INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX auth_users_username ON auth_users (username) WHERE username <> '';
	CREATE UNIQUE INDEX auth_users_email ON auth_users (email) WHERE email <> '';`,
	// 2: sessions.
	// The cookie holds a random token; only its SHA-256 is stored. Expiry is decided by the
	// server, from expires_at. The user is loaded with the session, so deleting an account or
	// changing its role is felt on the next request.
	`CREATE TABLE auth_sessions (
		id         TEXT PRIMARY KEY,
		user_id    TEXT NOT NULL REFERENCES auth_users (id) ON DELETE CASCADE,
		token_hash BLOB NOT NULL UNIQUE,
		user_agent TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		last_seen  INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX auth_sessions_user ON auth_sessions (user_id);
	CREATE INDEX auth_sessions_expires ON auth_sessions (expires_at);`,
	// 3: invites.
	// An invite stays after use as a record of who joined by it, so created_by and used_by are
	// plain ids without foreign keys: the people may be deleted later. setup marks the one-time
	// link that makes the first admin. Unset times and ids are 0 and '', as in auth_users.
	`CREATE TABLE auth_invites (
		id         TEXT PRIMARY KEY,
		token_hash BLOB NOT NULL UNIQUE,
		note       TEXT NOT NULL DEFAULT '',
		role       TEXT NOT NULL,
		data       TEXT NOT NULL DEFAULT '',
		setup      INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL DEFAULT '',
		used_by    TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at    INTEGER NOT NULL DEFAULT 0
	);`,
	// 4: one-time tokens (password reset, email confirmation, sign-in state).
	// user_id is empty for sign-in state, which belongs to nobody yet, so it has no foreign key.
	`CREATE TABLE auth_tokens (
		token_hash BLOB PRIMARY KEY,
		kind       TEXT NOT NULL,
		user_id    TEXT NOT NULL DEFAULT '',
		data       BLOB,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX auth_tokens_user ON auth_tokens (user_id, kind);
	CREATE INDEX auth_tokens_expires ON auth_tokens (expires_at);`,
	// 5: passkeys.
	// credential is the webauthn library's JSON, which is all public data. credential_id repeats
	// the authenticator's id from it, so that one credential can belong to one account only.
	`CREATE TABLE auth_passkeys (
		id            TEXT PRIMARY KEY,
		user_id       TEXT NOT NULL REFERENCES auth_users (id) ON DELETE CASCADE,
		credential_id BLOB NOT NULL UNIQUE,
		credential    BLOB NOT NULL,
		name          TEXT NOT NULL,
		created_at    INTEGER NOT NULL,
		last_used     INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX auth_passkeys_user ON auth_passkeys (user_id);`,
	// 6: identities at an OIDC provider.
	// The issuer and the subject together are the person. Nothing else the provider says (name,
	// address) ever finds an account.
	`CREATE TABLE auth_identities (
		issuer  TEXT NOT NULL,
		subject TEXT NOT NULL,
		user_id TEXT NOT NULL REFERENCES auth_users (id) ON DELETE CASCADE,
		PRIMARY KEY (issuer, subject)
	);
	CREATE INDEX auth_identities_user ON auth_identities (user_id);`,
}
