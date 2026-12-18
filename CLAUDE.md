# fox-auth

A Go library that gives a web service accounts and sign-in. What it does, every route and every setting
are in `README.md`; this file is for whoever changes the code.

The repository is **public**. No names, hosts, addresses or secrets of real people or installations, also
not in tests and commit messages. Examples use `example.com` and the documentation address ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Commands

```sh
gofmt -l .                # must print nothing
go vet ./...
go test -race ./...       # about 20 s
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
go mod tidy               # must change nothing
```

CI runs the first four on GitHub's own runners; keep the version of `govulncheck` there and here the same.
Never give this repository a self-hosted runner: anybody can open a pull request, and its code would run there.

## Layout

| File | What is in it |
|---|---|
| `config.go` | `Config`, defaults, what `New` refuses |
| `user.go`, `password.go`, `token.go` | Rules for names, addresses and passwords; hashing; secrets and their hashes |
| `store.go` | The interface `Store` and its errors. The comments are the contract. |
| `session.go` | Cookie, `Middleware`, `RequireUser`, `RequireAdmin` |
| `http.go` | Routes, JSON and error helpers, sign-in by password |
| `limit.go`, `clientip.go` | Limits on guessing; whose address a request came from |
| `register.go`, `invite.go` | Registration, invites, the setup link |
| `account.go`, `admin.go` | One's own account; other people's |
| `email.go`, `smtp.go` | Letters and the links in them |
| `ceremony.go` | State kept between the two halves of a passkey or provider sign-in |
| `passkey.go`, `oidc*.go` | Passkeys; the OpenID Connect provider |
| `sqlite/` | The `Store` in SQLite, and its migrations |
| `example/` | A runnable service and the end-to-end test |

A new route goes into the `register...Routes` function of its file, through `public`, `member` or `admin`,
which say who may call it, and into the tables of the README.

## Rules that are easy to break

**The database**

- A released migration is never edited. Add a new one at the end of `migrations`.
- Never read or write `PRAGMA user_version`: services count their own migrations there. Ours are in
  `auth_schema`. All tables begin with `auth_`.
- The DSN is the service's. Do not count on immediate transactions (begin each transaction with a write) or
  on foreign keys (delete dependent rows yourself). Only `migrate` asks for `BEGIN IMMEDIATE` itself: it must read
  the version under the lock.
- `sqlite/` imports no driver and cannot read a driver's errors. It writes first and asks afterwards why a
  write failed, see `CreateUser`.

**Secrets**

- A secret is stored only as its SHA-256 (`hashSecret`) and never logged, nor is a letter, a provider's
  claim or an address. In links it stands after `#`.
- A one-time secret is spent in one statement, `DELETE ... RETURNING` or a conditional `UPDATE`, never by a
  look and then a deletion.

**Races**

- A session or a credential is inserted only while what was verified is still true: the same password hash, the
  passkey, the identity. The condition is in the `INSERT` itself. Otherwise a reset that finishes meanwhile
  would leave a thief signed in.
- A limit must not be one that another site can use up for a visitor: `GET` routes are not protected by the
  cross-site check, so `/oidc/callback` counts nothing and `/oidc/start` refuses what is not a navigation.
- An attempt is counted before the check and given back afterwards (`limiter.take`, `giveBack`). Counting
  after it lets a burst of parallel guesses through.
- The errors of the service's `OnRegister` are wrapped in `ErrOnRegister`. Test for it first, as it may wrap
  anything, our own errors included.

**What an answer may tell**

- No answer says whether an address or an account exists: not by its text or status, not by the time it
  takes, not by the side effects a visitor could watch (letters, limits, links that stop working). See
  `handleForgotPassword`, `askToConfirm` and the dummy hash in `handleLogin`. The exceptions are
  `username_taken`, and `email_taken` where there is no `Mailer` or the visitor has proved the address is theirs.
- Accounts are never matched or merged by username or address.

**Admins**

- The last admin cannot be deleted or demoted; the check is inside the statement (`lastAdminGuard`). Two
  methods leave it out on purpose, `SyncRole` and `ShutOut`, because there the provider's word wins. `SetupLink` helps
  afterwards.
- `SetupLink` and the claim of a setup link count only admins who can sign in under the current settings
  (`SignInWays`); the last-admin rule counts all of them. A new way to sign in belongs into `SignInWays`.
- An invite for an admin is good only while its creator is an admin. The claim in `Register` decides
  (`inviteHasItsCreator`), `usable` only looks.

## Tests

- They are in the external package `foxauth_test`: they need `sqlite/`, which imports `foxauth`, and Go forbids
  the circle. What they need from inside goes through `export_test.go`.
- `newTestAuth` in `authtest_test.go` is a whole service in miniature, with a clock the test moves (`Config.Now`),
  a mailer that remembers letters, and cheap password hashes. Tests of the hashing call `UseRealHashes`.
- No `time.Sleep` and no network. The OIDC provider in `oidc_provider_test.go` and the mail server in
  `smtp_test.go` run inside the test.
- The start in the README is the function in `example_test.go`; a test compares them.

## Style

Plain, idiomatic Go. Comments say why, not what. Everything is in English. Commits have a subject in the past
tense, such as "Added passkeys".
