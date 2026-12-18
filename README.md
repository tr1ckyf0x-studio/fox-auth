# fox-auth

Sign-in for a Go web service, as a library: accounts with a password, passkeys and an OpenID Connect
provider, invites, sessions, letters for confirming an address and resetting a password, and
management of people for admins. Everything is kept in the SQLite database the service already has.

What it is not:

- It has **no screens**. It serves a JSON API under `/api/auth/`, and your front end calls it.
- It is **not a server** next to your service, and not an identity provider. Each service has its
  own accounts.

**Status: v0.1.** It works and is tested, but the Go API and the routes may still change between
minor versions; [CHANGELOG.md](CHANGELOG.md) says how. It needs Go 1.27.

- [Start](#start)
- [Configuration](#configuration)
- [Registration](#registration)
- [Changing settings later](#changing-settings-later)
- [Routes](#routes)
- [Notes for a front end](#notes-for-a-front-end)
- [Security notes](#security-notes)
- [OpenID Connect](#openid-connect)
- [Using it in an existing database](#using-it-in-an-existing-database)
- [Backing up](#backing-up)
- [Not included yet](#not-included-yet)

## Start

```sh
go get github.com/tr1ckyf0x-studio/fox-auth modernc.org/sqlite
```

```go
package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"

	_ "modernc.org/sqlite"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

func main() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:app.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		log.Fatal(err)
	}
	store, err := sqlite.New(ctx, db, sqlite.Options{})
	if err != nil {
		log.Fatal(err)
	}
	auth, err := foxauth.New(ctx, foxauth.Config{
		PublicURL:    "http://localhost:8080",
		Registration: foxauth.InviteOnly,
	}, store)
	if err != nil {
		log.Fatal(err)
	}
	if link, err := auth.SetupLink(ctx); err != nil {
		log.Fatal(err)
	} else if link != "" {
		log.Print("open this link to become the first admin: ", link)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth.Handler())
	mux.Handle("/hello", auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := foxauth.UserFrom(r.Context())
		fmt.Fprintln(w, "Hello,", user.Username)
	})))
	log.Fatal(http.ListenAndServe("localhost:8080", auth.Middleware(mux)))
}
```

- `Handler` serves the routes under `/api/auth/`. The prefix is fixed, so do not strip it.
- `Middleware` goes around everything. It finds out who sent the request and refuses cross-site
  requests that change something.
- `RequireUser` answers 401 to visitors; `RequireAdmin` also answers 403 to people who are not admins.
- `UserFrom(r.Context())` is the person who sent the request.
- A process that serves several sites has an `Auth` for each. They do not accept each other's people, so each
  site's routes need the `Middleware` of its own.
- `Wait` blocks until the letters under way are sent. Call it after `http.Server.Shutdown`.
- `SetupLink`, `CreateInvite` and `ResetLink` make links from Go code; invites and reset links can be
  made through the API too.

[`example/`](example/main.go) is a complete small service: settings from the environment, its own
table next to the library's, what an invite grants, and a clean shutdown. It has no pages, so try it
with curl. The log of the first start shows the setup link; its secret is what follows `#token=`.

```sh
go run ./example

curl -c admin.jar localhost:8080/api/auth/register \
  -d '{"token": "THE-SECRET", "username": "alice", "password": "correct horse battery"}'
curl -b admin.jar localhost:8080/api/auth/admin/invites \
  -d '{"note": "Bob", "data": {"apps": ["demo"]}}'
curl -c bob.jar localhost:8080/api/auth/register \
  -d '{"token": "THE-SECRET-OF-THE-INVITE", "username": "bob", "password": "another long password"}'
curl -b bob.jar localhost:8080/api/apps
```

## Configuration

### Config

Only `PublicURL` is required. `New` returns an error for what is in the last column.

| Field | Meaning | Default | Refused |
|---|---|---|---|
| `PublicURL` | The address people see, such as `https://example.com`. Passkeys are bound to its host, links begin with it. | none | Empty; anything after the host except a single `/`; `http`, except for `http://localhost` with any port; a host that cannot be a passkey domain, see below |
| `SiteName` | The name in letters and in the browser's passkey dialog | the host of `PublicURL` | |
| `Identifier` | What people sign in with: `ByUsername` or `ByEmail` | `ByUsername` | Any other value |
| `Registration` | Who may register: `Open`, `InviteOnly` or `Closed` | `Closed` | Any other value; `Open` with `ByEmail` and no `Mailer` |
| `SessionTTL` | How long a session lives without being used | 90 days | Negative |
| `InviteTTL` | How long an invite or a setup link works | 7 days | Negative |
| `ResetTTL` | How long a link for a new password works | 24 hours | Negative |
| `ConfirmTTL` | How long a link that confirms an address works | 24 hours | Negative |
| `TrustedProxies` | The proxies in front of the service, see [Behind a proxy](#behind-a-proxy) | none: no header is believed | |
| `ClientIPHeader` | A header with the visitor's address, such as `CF-Connecting-IP` | none | Set without `TrustedProxies` |
| `OIDC` | An external provider | nil: off | see [OIDCConfig](#oidcconfig) |
| `Mailer` | Sends letters | nil: no letters | Missing with `ByEmail` and `Open` |
| `MailText` | Writes the letters, see below | short plain English | |
| `Links` | Paths of your front end | see [Links](#links) | see there |
| `Logger` | A `*slog.Logger` | `slog.Default()` | |
| `Now` | The clock, for tests | `time.Now` | |

**Hosts that cannot be a passkey domain** are IP addresses (`https://192.0.2.1`), names of a single
part other than `localhost` (`https://intranet`) and names with letters outside ASCII: write
`xn--mnchen-3ya.example`, not `münchen.example`. `New` refuses them even if nobody will use a passkey.

`MailText` gets the kind of the letter and the link, and returns the subject and the text. The kinds
are `MailReset`, `MailConfirm` and `MailAlreadyRegistered`, which says that somebody tried to register
with an address that has an account.

### Links

Paths of your pages. Each must start with exactly one `/`, otherwise `New` refuses it. Write them
without `?` and `#`: the library adds its own.

| Field | Default | What leads there |
|---|---|---|
| `Invite` | `/invite` | An invite, with a secret |
| `Setup` | `/setup` | The setup link, with a secret |
| `Reset` | `/reset` | A link for a new password, with a secret |
| `Confirm` | `/confirm` | A letter that confirms an address, with a secret |
| `Login` | `/login` | The letter `MailAlreadyRegistered`; a sign-in through the provider that failed, with `?error=` and a [code](#through-the-provider) |
| `AfterLogin` | `/` | A sign-in through the provider that named no page to return to |

### OIDCConfig

See [OpenID Connect](#openid-connect) for how it behaves.

| Field | Meaning | Default | Refused |
|---|---|---|---|
| `Name` | For the button on your sign-in page | empty | |
| `Issuer` | The provider's address, exactly as the provider writes it | none | Empty; `http`, except for `localhost`; no host |
| `ClientID` | From the provider | none | Empty |
| `ClientSecret` | From the provider | empty | |
| `Scopes` | What to ask for | `openid`, `profile`, `email` | A list without `openid` |
| `GroupsClaim` | The claim with a person's groups | `groups` | |
| `RequiredGroup` | Only its members may sign in through the provider | empty: no such rule | |
| `AdminGroup` | Its members are admins, everybody else who comes through the provider is not | empty: the provider has no say in roles | |

`New` does not call the provider. The service starts, and passwords work, while the provider is down.

### SMTPConfig

`NewSMTPMailer` makes a `Mailer` for an SMTP server. Any other type with a method
`Send(ctx context.Context, m Message) error` will do as well.

| Field | Meaning | Refused |
|---|---|---|
| `Addr` | Host and port, such as `mail.example.com:587`. Port 465 means TLS from the start, any other port means STARTTLS. | Anything but a host and a port number |
| `Username`, `Password` | Both empty for a server that asks for none | One without the other |
| `From` | `noreply@example.com` or `Example <noreply@example.com>` | Not an address; an address outside ASCII |

The connection is always encrypted and the certificate always checked: a server without TLS gets no
letters. `NewSMTPMailer` does not connect, so a wrong password shows only with the first letter, in
the log.

## Registration

### Modes

| `Registration` | Who may register |
|---|---|
| `Open` | Anybody. An invite is possible too, for its role and data. |
| `InviteOnly` | Whoever has an invite |
| `Closed` | Nobody but the first admin. Invites are refused as well, although an admin can still make them. |

In every mode the setup link works while there is no admin who can sign in, and
[`RequiredGroup`](#who-may-sign-in) lets its members in through the provider.

### Invites

An invite works once and for `InviteTTL`. It carries a role, a note for the admins and `data`: any
JSON up to 16 KB, which the library hands to your service when the account is made:

```go
store, err := sqlite.New(ctx, db, sqlite.Options{
	OnRegister: func(ctx context.Context, tx *sql.Tx, u foxauth.User, inviteData json.RawMessage) error {
		// Store what inviteData grants to u.ID. It is nil if there is no invite or it has no data.
		return nil
	},
})
```

`OnRegister` runs for every new account, in the transaction that creates it, so use `tx` there and
not the database. If it returns an error there is no account and the invite stays unused.

Opening an invite's link uses nothing up, so previews in messengers do no harm; only a finished
registration does. The link is shown once, when the invite is made. A used invite stays in the list
as a record of who came by it.

An invite for an **admin** works only while the admin who made it is one. Otherwise somebody could make
it, lose the role and come back with it. After a demotion or a deletion it is `invite_invalid`, but still in the
list. Invites for users stay good, and so does one your service makes itself, by `CreateInvite` with the zero `User`.

### The first admin

`SetupLink` returns a link that makes whoever opens it the first admin, or `""` if there is an admin who
can sign in. Call it at each start and write it to the log, as in [Start](#start). This means:

- Each call replaces the previous link. Only the newest one works, and for `InviteTTL` at most.
- The log holds a secret until there is an admin. Afterwards all setup links are dead.
- If a service has no admin left who can sign in, the next start shows a new link. It makes a new account;
  that admin can then promote others. It happens when an OIDC provider demotes the last admin, or
  after a [change of settings](#changing-settings-later).
- Where people confirm their address first (see below), a restart between the registration and the
  click in the letter ends that registration. Begin again with the new link.

### Username or email

With `ByUsername` people sign in with a username and may have an address. With `ByEmail` the address
is the login and there are no usernames. Whether there is a `Mailer` decides what happens to the
address:

| | Without a `Mailer` | With a `Mailer` |
|---|---|---|
| `ByUsername` | It is stored as typed, unconfirmed. Nobody can reset a password by letter. | The account exists at once, **without** the address. It gets the address when the link in the letter is opened. |
| `ByEmail` | The account exists at once and its address is unconfirmed. `New` refuses this with `Open`. | **Confirm first**: there is no account until the link in the letter is opened. |

"Confirm first" keeps people from taking somebody else's address:

- `POST /register` answers 202 and signs nobody in. Signing in before the letter is opened fails like
  a wrong password. Opening the link makes the account; the person then signs in with their password.
- It is the same for **invited people** and for the **first admin**: they too must receive a letter. The
  first admin of such a service needs a mail server that works; if no letter comes, the log says why.
- An invite is used only when the link is opened. Several people may register with one invite
  meanwhile; the first to open the letter gets it, the others are told `invite_invalid`.
- Registering with an address that has an account gets the same answer, and the owner of the address
  gets a letter that says so.

Whoever proves to own an address gets it: an account that has the same address without ever having
confirmed it loses the address and keeps everything else. Only addresses stored while there was no
`Mailer` can be lost like this.

### Rules

- A password has at least 10 characters and at most 256 bytes.
- A username has 2 to 32 characters: `a` to `z`, digits, `.`, `_` and `-`, beginning with a letter or a
  digit. Capital letters and spaces around it are corrected, so `"Alice "` signs in as `alice`.
- An address must be ASCII. It is stored in lower case.
- A display name has at most 100 characters.

## Changing settings later

Settings are read at the start of the service, and accounts stay as they were made. So a new setting can
leave people without a way to sign in. Nothing is deleted: setting it back brings everybody back.

| Change | What it does to existing accounts |
|---|---|
| `ByUsername` to `ByEmail` | People sign in with their address from now on. **Whoever has none cannot** use their password, and nobody can add it for them. They can add it themselves while they are still signed in, or after signing in with a passkey, by `POST /email`. |
| `ByEmail` to `ByUsername` | **Nobody can** use their password: these accounts have no username, and there is no way to get one. Passkeys still work. |
| `OIDC` switched off | Whoever came through the provider has no password here and **cannot sign in**. Open sessions go on. |
| `OIDC` with another `Issuer` | The same, and whoever comes through the new provider gets a new account. A changed spelling of the same address is another issuer too. |
| `RequiredGroup` or `AdminGroup` added | It applies to each person at their next sign-in through the provider. With `AdminGroup` admins who are not in the group lose the role then. |
| `Registration` | Nothing. Invites that are out are refused while the mode is `Closed`. |
| `Mailer` added | Addresses from before stay unconfirmed. They still work as a login, but get no letter for a new password until they are confirmed with `POST /email`. |
| A shorter `SessionTTL` | Sessions that have not been used for that long end at once. Use is recorded about once a day, so a very short one may end a session that was used today. The other times apply to new links only. |
| `PublicURL` with another host | Everybody is signed out and every passkey is useless. Links already sent lead to the old address. |

Choose `Identifier` **once**, before the first account.

If a change leaves **no admin who can sign in**, `SetupLink` gives a link again, and the log has a warning with the
number of admins it concerns. The link makes a new admin, as at the first start. To count as able to sign in an
admin needs a password and a login name of the current `Identifier`, or an account from the current `Issuer`; a
passkey alone does not count, since its device may be out of reach.

## Routes

All paths are under `/api/auth`. Bodies and answers are JSON; times are RFC 3339 in UTC. An error is a
status and a code:

```json
{"error": "invalid_credentials"}
```

Any route may answer with these:

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | The body is not JSON, has an unknown field or is over 64 KB |
| 401 | `unauthorized` | Nobody is signed in, on a route that needs it |
| 403 | `forbidden` | Not an admin, on an admin route |
| 403 | `cross_site` | A request that changes something came from another site |
| 404 | `not_found` | No such route |
| 405 | `method_not_allowed` | The header `Allow` says which methods there are |
| 429 | `too_many_attempts` | The header `Retry-After` says for how many seconds. Routes with a [limit](#limits) only |
| 500 | `internal` | A fault of the service; the log has the cause |

`cross_site` and `internal` may also come from your own routes, because `Middleware` gives them.

A **user** in an answer is:

```json
{
  "id": "Mdzqsogai6T-ry17O2CIog",
  "username": "alice",
  "email": "alice@example.com",
  "email_confirmed": true,
  "display_name": "Alice",
  "role": "admin",
  "has_password": true,
  "created_at": "2027-01-01T12:00:00Z"
}
```

`role` is `user` or `admin`. `username` and `email` may be empty, for people who come through a provider
even both.

### For visitors

| Route | Body | Answer | Errors |
|---|---|---|---|
| `GET /config` | | 200, see [below](#what-get-config-is-for) | |
| `POST /login` | `login`, `password` | 200 user, signed in | 401 `invalid_credentials`; 429 |
| `POST /logout` | | 204, also for visitors | |
| `POST /register` | `username` or `email`, `password`; optional `token` (of an invite or a setup link), `display_name`; with `ByUsername` also an optional `email` | 201 user, signed in; or 202 `{"status": "confirm_email"}`: the account appears when the letter is opened | 400 `invalid_username`, `invalid_email`, `invalid_display_name`, `password_too_short`, `password_too_long`; 403 `invite_required`, `registration_closed`; 404 `invite_invalid`; 409 `username_taken`, `email_taken` (only without a `Mailer`); 429 |
| `POST /invite/check` | `token` | 200 `{}`: the invite can be used now. It stays unused. | 404 `invite_invalid`; 429 |
| `POST /password/forgot` | `email` | 202 `{}`, whether or not there is such an account. A letter goes out only if the account has confirmed the address and has a password, and only with a `Mailer`. | 429 |
| `POST /password/reset` | `token`, `new` | 204. Signs nobody in, ends all sessions, removes the passkeys. | 400 `password_too_short`, `password_too_long`; 404 `link_invalid`; 429 |
| `POST /email/confirm` | `token` | 200 `{"status": "confirmed"}`: an account has a new address; or `{"status": "registered"}`: the account now exists. Signs nobody in. | 404 `link_invalid`, `invite_invalid`; 409 `email_taken`; 429 |

With `ByEmail`, `POST /register` with a `username` is a `bad_request`.

### For the signed-in person

| Route | Body | Answer | Errors |
|---|---|---|---|
| `GET /me` | | 200 user | |
| `POST /password` | `current`, `new` | 204. Ends the other sessions and the links sent earlier, keeps the passkeys. | 400 `password_too_short`, `password_too_long`; 403 `wrong_password`; 409 `no_password`; 429 |
| `POST /email` | `email`, `password` | With a `Mailer` 202 `{"status": "confirm_email"}`: the address changes when the letter is opened. Without one 200 user. With `ByUsername` an empty `email` removes the address at once: 200 user. | 400 `invalid_email`; 403 `wrong_password`; 409 `no_password`, `email_taken` (only without a `Mailer`); 429 |
| `GET /sessions` | | 200, a list of `id`, `user_agent`, `created_at`, `last_seen`, `expires_at`, `current` | |
| `DELETE /sessions/{id}` | | 204. The current one may be ended too. | 404 `not_found` |
| `POST /sessions/revoke-others` | | 204 | |

`no_password` means the account comes from a provider. With a `Mailer`, `POST /email` answers 202 for an
address that belongs to somebody else too, and no letter goes out.

### Passkeys

| Route | Body | Answer | Errors |
|---|---|---|---|
| `GET /passkeys` | | 200, a list of `id`, `name`, `created_at`, `last_used` (null before the first use) | |
| `DELETE /passkeys/{id}` | | 204 | 404 `not_found` |
| `POST /passkeys/register/begin` | `password`, the current one | 200 `{"publicKey": {...}}` for the browser | 403 `wrong_password`; 409 `no_password`, `too_many_passkeys`; 429 |
| `POST /passkeys/register/finish?name=...` | The browser's credential | 201, the new passkey as in the list | 400 `ceremony_expired`, `invalid_name`, `invalid_passkey`; 403 `wrong_password`; 409 `passkey_exists`, `too_many_passkeys` |
| `POST /passkeys/login/begin` | | 200 `{"publicKey": {...}}` for the browser | 429 |
| `POST /passkeys/login/finish` | The browser's credential | 200 user, signed in | 400 `ceremony_expired`; 401 `invalid_credentials`; 429 |

The first four need a signed-in person, the last two are for visitors. Between begin and finish there
are 10 minutes, and each begin allows one finish, good or bad. An account has at most 20 passkeys. The
name is optional and has at most 100 characters. `wrong_password` at the finish means that the password
was changed since the beginning.

### Through the provider

These exist only with `Config.OIDC`.

| Route | Input | Answer |
|---|---|---|
| `GET /oidc/start` | `?return=/page`, optional | A redirect to the provider, so it can be a plain link. A failure is a redirect to `Links.Login`. Only for following a link: an image, a script or `fetch` gets 400 `bad_request`. |
| `POST /oidc/start` | Body: `token` of an invite or a setup link, `return`; both optional | 200 `{"url": "..."}`: send the browser there. Errors: 429; 500 `internal`; 503 `provider_unavailable` |
| `GET /oidc/callback` | From the provider | A redirect to `return`, or to `Links.Login` after a failure |

`return` must be a path on your site. Anything else is replaced by `Links.AfterLogin`. A failure adds
`?error=` and one of these codes to `Links.Login`:

| Code | Meaning |
|---|---|
| `no_access` | Not in `RequiredGroup`, or a new person without an invite in the mode `InviteOnly` |
| `registration_closed` | A new person in the mode `Closed` |
| `invite_invalid` | The invite is used, expired or unknown, or its creator [may not give what it grants](#invites) |
| `email_taken` | With `ByEmail`: another account has confirmed this address |
| `ceremony_expired` | The sign-in was begun in another browser, more than 10 minutes ago, or is finished already |
| `provider_denied` | The provider sent an error, for example because the person declined |
| `provider_error` | The provider's answer is not good; the log has a warning with the reason |
| `provider_unavailable` | The provider cannot be reached; the log has a warning |
| `too_many_attempts` | Only at the start, see [Limits](#limits) |
| `internal` | A fault of the service |

### For admins

| Route | Body | Answer | Errors |
|---|---|---|---|
| `GET /admin/users` | | 200, a list of users | |
| `PUT /admin/users/{id}/role` | `role`: `user` or `admin` | 200 user | 400 `invalid_role`; 404 `not_found`; 409 `last_admin` |
| `DELETE /admin/users/{id}` | | 204 | 404 `not_found`; 409 `last_admin` |
| `POST /admin/users/{id}/reset-link` | | 200 `{"link": "..."}`, to pass on to the person | 404 `not_found`; 409 `no_password` |
| `GET /admin/invites` | | 200, a list of invites, used and expired ones included | |
| `POST /admin/invites` | `note` (up to 200 characters), `role`, `data`; all optional | 201 `{"invite": {...}, "link": "..."}` | 400 `invalid_invite` |
| `DELETE /admin/invites/{id}` | | 204 | 404 `not_found`; 409 `invite_used` |

An **invite** is:

```json
{
  "id": "XbawQEZ3ejY89bPqMTI35w",
  "note": "Bob",
  "role": "user",
  "data": {"apps": ["demo"]},
  "created_by": "Mdzqsogai6T-ry17O2CIog",
  "used_by": "",
  "created_at": "2027-01-01T12:00:00Z",
  "expires_at": "2027-01-08T12:00:00Z",
  "used_at": null
}
```

`created_by` and `used_by` are ids of users, who may have been deleted since. `last_admin` means that the
change would leave the service without an admin.

## Notes for a front end

**The same origin.** Serve the front end and `/api/auth/` from `PublicURL`. The session is an `HttpOnly`,
`SameSite=Lax` cookie that scripts cannot read: `__Host-foxauth`, or `foxauth` on `http://localhost`.
Three more appear for the minutes of a ceremony: `…-passkey-login`, `…-passkey-register` and `…-oidc`.

**The link to the provider.** Lead to `/api/auth/oidc/start` with a plain `<a>` and not with the link component of a
framework: those fetch pages ahead of the click, and a prefetch would begin a ceremony if it were not refused.

### What GET /config is for

It tells the pages what to show, so that they need no settings of their own:

```json
{"identifier": "username", "registration": "invite", "oidc": {"name": "Example ID"}, "email": true}
```

`identifier` is `username` or `email`, `registration` is `open`, `invite` or `closed`, `oidc` is null
without a provider, and `email` says whether letters can be sent: without them a link "forgot your
password?" makes no sense.

### Secrets in links

Links look like `https://example.com/invite#token=SECRET`. Browsers do not send the part after `#`, so
the secret is in no server log and no `Referer`. It also means that only a script can read it: take it
from `location.hash`, remove it from the address with `history.replaceState`, and send it as `token` in
the body.

| Page | Sends the secret to |
|---|---|
| `Invite`, `Setup` | `POST /invite/check` to see whether the link is good, then `POST /register` or `POST /oidc/start` |
| `Reset` | `POST /password/reset`, with the new password |
| `Confirm` | `POST /email/confirm`. Do it after a click on a button: some mail programs open links by themselves, scripts included. |

### Passkeys in the browser

```js
const post = (path, body) => fetch("/api/auth" + path, {method: "POST", body: JSON.stringify(body)})

// Signing in. No name is asked for: the browser offers the passkeys it has for the site.
const {publicKey} = await (await post("/passkeys/login/begin")).json()
const credential = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
})
const answer = await post("/passkeys/login/finish", credential)
```

Adding one is the same with `/passkeys/register/begin`, `parseCreationOptionsFromJSON`,
`navigator.credentials.create` and `/passkeys/register/finish`.

### A front end that renders on its own server

The session cookie is set only when somebody signs in, and the browser keeps it for 400 days. How long
the session lives within that time is decided by the service: using it extends it. So when your
front-end server asks for data on behalf of a visitor, it passes the visitor's `Cookie` header on and has
no renewed cookie to pass back.

That holds for reading. The routes for signing in, registering, signing out, passkeys and `/oidc/` do
set cookies. Let the browser call them itself, or pass `Set-Cookie` back.

Such a server is also a [proxy](#behind-a-proxy): it must pass on `X-Forwarded-For`, adding the address the
request came from, and the header named in `ClientIPHeader`, if there is one. Its own address belongs in `TrustedProxies`.
Otherwise all visitors share one set of [limits](#limits).

## Security notes

What a service owner should know.

### Limits

| What | Limit |
|---|---|
| Wrong passwords for one account, at sign-in and where the current password is asked for | 10 in 15 minutes |
| Failed sign-ins from one address, by password and by passkey together | 30 in 15 minutes |
| Registrations and checks of an invite, together, from one address | 30 in 15 minutes; with a good invite they do not count, except where people confirm first |
| Tries of a link for a new password, from one address | 30 in 15 minutes |
| Tries of a link that confirms an address, from one address | 30 in 15 minutes |
| Requests for a new password, from one address | 30 in 15 minutes |
| Changes of the email address, for one account | 30 in 15 minutes |
| Passkey sign-ins begun, from one address | 60 in 15 minutes |
| Sign-ins through the provider begun, from one address | 60 in 15 minutes |
| Letters to one email address | 3 an hour, and 3 more an hour for new passwords |

- They are kept **in memory, for each process**. A restart forgets them, and two processes allow twice as
  much.
- Ten wrong guesses lock the account's password sign-in for everybody, its owner included, until the 15
  minutes are over or the password is reset. Passkeys and the provider still work.
- The way back from the provider, `GET /oidc/callback`, has no limit: there is nothing to guess, and any page could
  make a visitor's browser use the limit up.
- IPv6 addresses count by their /64.
- A letter over the limit is left out without a word, because the answer must not tell who has an
  account.

### Behind a proxy

Limits need the visitor's address. Without `TrustedProxies` it is the address of the connection. Behind
a proxy that is the proxy's, so **all visitors share one limit** and one of them can lock out the rest.

**One proxy.** It runs at `10.0.0.2` and appends the address it sees to `X-Forwarded-For`:

```go
TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
```

A visitor at `203.0.113.9` tries to hide and sends `X-Forwarded-For: 198.51.100.1`. The service gets
`198.51.100.1, 203.0.113.9` and reads it from the right: the first address that is not a trusted proxy is
the visitor, `203.0.113.9`. What stands left of it is ignored.

**A tunnel in front of the proxy.** Requests come from a CDN through its connector at `10.0.0.3` to the
proxy at `10.0.0.2`. The proxy sees only the connector and sends `X-Forwarded-For: 10.0.0.3`. The visitor's
address is in a header of the CDN:

```go
TrustedProxies: []netip.Prefix{
	netip.MustParsePrefix("10.0.0.2/32"),
	netip.MustParsePrefix("10.0.0.3/32"),
},
ClientIPHeader: "CF-Connecting-IP",
```

Every address in the chain is trusted, so the header is believed. If somebody reaches the proxy without
the CDN and sends that header, the chain holds their own address, which is not trusted: it wins and the
header is ignored.

List the proxies and nothing else. Whoever sends requests from a trusted address can claim to be anybody,
so a whole home or office network does not belong there.

### Passwords and passkeys

- A **reset removes the passkeys** and ends all sessions, whether the link came in a letter or from an
  admin. A reset is how a person takes back a stolen account, and whoever stole it may have added a
  passkey. Tell people before they use the link that they must add their passkeys again.
- An ordinary **change of the password keeps the passkeys**. After changing it because somebody knew it,
  look at the list of passkeys and delete the strange ones.
- **Deleting a passkey does not end sessions**, not even one that began with it. `POST /sessions/revoke-others`
  does.
- **Changing the domain makes every passkey useless**: they are bound to the host of `PublicURL`. People
  sign in with their password and add new ones.
- Accounts that came **through the provider have no password and no passkey here**, and cannot get one.
  They would be a way around the provider's own checks.
- A password is hashed with Argon2id, which takes 64 MB of memory each time. At most four run at once, so
  allow the service 256 MB for it.

### Accounts

- An account is never found by its name or address when somebody comes through a provider, so nobody gets
  into an account by calling themselves the same.
- Deleting a person or changing their role takes effect with their next request.
- The last admin cannot be deleted or demoted through the API. The provider can do it, see below.
- **After removing an admin** think of the links for a new password they may have made: each opens the account of
  another person, and works for `ResetTTL`. The library keeps no list of who made them. A newer link for the same
  person replaces the older one. Invites for admins that they made are dead already; look through the others.
- The admin routes ask for no password. Whoever gets hold of an **open admin session** can do what the admin can,
  for example make a link for a new password of any account, the admin's own included.
- Secrets in links and cookies are stored only as SHA-256. They are never logged, except the setup link
  if your service logs it.

## OpenID Connect

Register the service at the provider as a web application with this redirect address:

```
https://example.com/api/auth/oidc/callback
```

which is `PublicURL` and `/api/auth/oidc/callback`. The flow is the authorization code flow with PKCE.

- **`Issuer` must be spelled exactly as the provider writes it**, a final `/` included. It is the value of
  `issuer` in `<Issuer>/.well-known/openid-configuration`. If it differs, every sign-in ends with
  `provider_unavailable`. Accounts are found by the issuer and the subject, so people whose provider gets
  another address count as new.
- **Tokens must be signed with an asymmetric key**, such as RS256 or ES256. Some providers use HS256 when
  no signing key is chosen, Authentik among them: choose one there. The sign of it is `provider_error` and
  `unexpected signature algorithm` in the log.
- The provider's name for the person, the display name and the address are read **once**, when the account
  is made. If the username is taken the account gets another, `alice-2`. An address is stored as confirmed
  only if the provider says it is verified. An unverified one is stored only without a `Mailer`. An address
  that is taken is left out, except with `ByEmail`, where a verified address that another account has
  confirmed is the error `email_taken`.
- There is no link between accounts. Somebody with a password account who comes through the provider gets
  a second account.

### Who may sign in

Somebody who already came through the provider signs in again whatever `Registration` says, as long as
they are in `RequiredGroup`, if there is one. For a new person:

| | Without `RequiredGroup` | With `RequiredGroup` |
|---|---|---|
| `Open` | Gets an account | Members get an account, others `no_access` |
| `InviteOnly` | Needs an invite, brought to `POST /oidc/start`, otherwise `no_access` | The same: members need no invite |
| `Closed` | `registration_closed` | The same: members need no invite |

An invite never replaces the group. A member who brings one uses it up, for its role and data, and is
refused with `invite_invalid` if it is no good. In the mode `Closed` it is ignored.

With `AdminGroup` the provider decides the role of everybody who comes through it, at every sign-in. It
counts for more than the role in an invite, in the setup link or the one an admin has set here. So whoever
opens the setup link and then comes through the provider must be in `AdminGroup`: otherwise the link is used up
for an ordinary account, and the next call of `SetupLink` makes another.

### Groups

Groups are read from the ID token, or else from userinfo. Many providers send them only if `Scopes` has
one for them, such as `groups`.

- They are checked **at sign-in, not during a session**. Somebody taken out of a group stays signed in as
  before until their next sign-in. To shut somebody out at once, delete their account here as well.
- A person who signs in and is **no longer in `RequiredGroup`** is refused, and all their sessions end. With
  `AdminGroup` they also lose the admin role, and with it the [invites for admins](#invites) they made. This
  happens even to the last admin. Without `AdminGroup` the role is yours to take: demote or delete them here.
- It concerns only the account from the provider. A password the same person also has here keeps working,
  because it belongs to another account.
- So a provider that **stops sending the groups claim**, after a change of its settings for example, signs
  people out and demotes admins one by one, each at their next sign-in. The log has a warning each time:
  `the provider sent no groups claim`. If the provider cannot be reached, nobody loses anything.

## Using it in an existing database

`sqlite.New` creates its tables in the database you give it and brings them up to date at every start.

- Its tables begin with `auth_`. Its migrations are counted in the table `auth_schema`, and it **never
  touches `PRAGMA user_version`**, so your own migrations may go on counting there.
- Missing migrations run in one transaction: after a failure the database is as it was. A database from a
  newer version of the library is refused.
- Several processes may start at once on a database that exists: one upgrades it and the others wait, as long
  as `busy_timeout` allows. Let one process create a new file, though: while the first connection switches it to
  WAL, SQLite may refuse the second with "database is locked". A database that is up to date is only read.
- It imports no driver. It is tested with `modernc.org/sqlite`.
- Open the database with a `busy_timeout`, or writes at the same moment fail. Foreign keys are not needed for
  the library's own tables, but see the next point.
- Nothing tells your service that an account was deleted. Let your tables refer to the id and have foreign
  keys on in the DSN:

  ```sql
  user_id TEXT NOT NULL REFERENCES auth_users (id) ON DELETE CASCADE
  ```

  With foreign keys on, a reference without `ON DELETE CASCADE` makes deleting the person fail.

For another database, write your own `foxauth.Store`; its comments say what each method must promise.

## Backing up

Everything is in that one database, so your backup of it has the accounts too. Do not copy the file of a
running service: take a consistent copy with `VACUUM INTO 'backup.db'` or sqlite3's `.backup`.

- A copy holds password hashes and addresses. Keep it as carefully as the database.
- Restoring an old copy brings back what it held: passwords changed since, deleted people, passkeys and
  sessions that were ended.

Make one before updating the library: after its migrations an older version refuses the database.

## Not included yet

- Signing in by a link in a letter
- Ready-made screens
- Linking an account of the provider to an account that exists here
- Changing a username or a display name

## License

[MIT](LICENSE)
