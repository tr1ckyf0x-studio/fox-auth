# Changelog

While the version begins with 0, a minor version may change the Go API or the routes; this file says
how. Database migrations run by themselves and are never edited once released.

## 0.1.0

The first version.

- Accounts with a password, by username or by email, stored in SQLite
- Three registration modes, invites that carry a role and the service's own data, and a setup link for
  the first admin, also when a change of settings has left no admin who can sign in
- Sessions: a list, ending one or all others, sliding expiry
- Passkeys
- Sign-in through one OpenID Connect provider, with a required group and an admin group
- Letters by SMTP for confirming an address and for a new password
- Managing people and invites for admins
- Limits on guessing and on letters
- `Middleware`, `RequireUser` and `RequireAdmin` for the service's own routes
