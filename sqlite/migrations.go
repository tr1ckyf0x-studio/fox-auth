package sqlite

// migrations is applied in order; the index plus one is the version stored in auth_schema.
// A released migration is never edited: add a new one instead.
var migrations = []string{
	// 1: users.
	// An empty username or email means "not set" (the service signs in by only one of them),
	// so the unique indexes skip empty values. NOCASE: "Fox" and "fox" are the same person.
	`CREATE TABLE auth_users (
		id              TEXT PRIMARY KEY,
		username        TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
		email           TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
		display_name    TEXT NOT NULL DEFAULT '',
		email_confirmed INTEGER NOT NULL DEFAULT 0,
		password_hash   TEXT NOT NULL DEFAULT '',
		role            TEXT NOT NULL,
		created_at      INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX auth_users_username ON auth_users (username) WHERE username <> '';
	CREATE UNIQUE INDEX auth_users_email ON auth_users (email) WHERE email <> '';`,
}
