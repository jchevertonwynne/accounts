# accounts

One account for the apps on the k3s cluster described in
[homelab](https://github.com/jchevertonwynne/homelab), served at
<https://accounts.jchevertonwynne.uk>.

An app that is open to the internet uses it to answer two questions: who is
this, and whose data may they use? The data itself (weigh-ins, warm-up plans)
stays in each app, filed under the account's id.

- **Sign-in is with Google**, asking only for an email address. There are no
  passwords here. How someone signs in is a row in its own table, so another
  way can be added without changing what an account is.
- **Accounts are by invitation.** The owner makes a link, which works once,
  within 7 days. Anyone else who signs in is told they need one, and nothing
  about them is stored.
- **People share with each other, per app.** Someone makes a link offering a
  role, such as weight-tracker's "coach", and whoever accepts it gets that role
  over their data. Either side can end it. It needs an existing account, so
  only the owner decides who joins.
- **Apps declare their own roles and settings.** This service stores them and
  gives them no meaning.

## The first account

`--owner-email` names the owner. The first Google sign-in with that address
claims the account. From then on it belongs to that Google login, and the flag
is ignored: changing it hands nothing over. Until it is claimed, a wrong address
can be corrected by restarting with the right one.

## Adding an app

1. Make it a token: `openssl rand -hex 32`. The app gets the token, as a
   Secret.
2. Add it to the file `--apps-file` names. That holds only the token's hash
   (`printf %s "$TOKEN" | shasum -a 256`), so the file is not a secret:

   ```json
   {
     "weight-tracker": {
       "url": "https://weight.jchevertonwynne.uk/",
       "redirect_uris": ["https://weight.jchevertonwynne.uk/auth/callback"],
       "token_sha256": "..."
     }
   }
   ```

3. Let the app's pod reach the internal port in this app's NetworkPolicy.

### Signing someone in

1. The app makes a random `state` and PKCE verifier, keeps both in a
   short-lived cookie, and redirects to
   `/authorize?app=…&redirect_uri=…&state=…&code_challenge=…` on the public
   site. The challenge is always S256.
2. The browser comes back to `redirect_uri` with `code` and `state`. The app
   checks `state` against its cookie.
3. The app trades the code at `POST /v1/token` for a session token, and keeps
   that in a `__Host-`, `HttpOnly` cookie of its own.
4. On each request the app asks `POST /v1/caller` who that is. It can keep the
   answer for about a minute, which is then how long a removed coach still gets
   in.

A code lasts a minute and works once. A session lasts 30 days, and an app's
ends when the sign-in it came from does.

### The internal API

It is on its own port (`--internal-addr`), which cloudflared must never route
to. Every call carries `Authorization: Bearer <the app's token>`, and an app
sees only its own sessions, settings and grants.

| | |
|---|---|
| `PUT /v1/manifest` | declare the app's label, roles and settings; call it at startup |
| `POST /v1/token` | `{code, code_verifier, redirect_uri}` → `{token, caller}` |
| `POST /v1/caller` | `{token}` → the caller, or 404 once the session has ended |
| `POST /v1/allows` | `{account, permission, owner}` → `{allowed}`, for something an app does with nobody there, such as a reminder |
| `GET /v1/deleted` | → `{accounts}`, the id of every deleted account, whose data the app must delete |
| `PUT /v1/settings` | `{token, settings}` → replace that account's settings |
| `POST /v1/sign-out` | `{token}` → end the app's session |
| `GET /backup.db` | the database, for the backup job's own token |

A manifest:

```json
{
  "label": "Weight tracker",
  "roles": {
    "coach": { "label": "Coach (read only)", "can": ["entries:read"] }
  },
  "settings": {
    "unit": { "type": "string", "enum": ["kg", "lb"], "default": "kg" }
  }
}
```

A setting's `type` is `string`, `integer`, `number` or `boolean`. A new manifest
replaces the old one: a role that is gone opens nothing, and a stored setting
that no longer fits reads as its default.

A caller:

```json
{
  "account": { "id": "9f2c…", "name": "Alex" },
  "owner": false,
  "settings": { "unit": "kg" },
  "access": [
    { "account": { "id": "41ab…", "name": "Sam" }, "role": "coach", "can": ["entries:read"] }
  ],
  "expires_at": 1798761600
}
```

`access` lists the other people whose data the caller may use in this app. An
app is never told anyone's email address.

## Running it

```sh
make run     # http://localhost:8098, signing in by typing an address
make check   # rustfmt, clippy, tests: what CI runs
```

`make run` uses `--dev-login`, which stands in for Google and is refused unless
`--public-url` is localhost. It registers `example` on port 8080 with the token
`example-dev-token`, `warmups` on port 8097 with
`warmups-dev-token`, `weight-tracker` on port 8090 with
`weight-tracker-dev-token`, and `list` on port 8094 with `list-dev-token`.

In production it takes `--google-client-id` and `--google-client-secret-file`
instead. The Google client's redirect address is `/auth/google/callback` on the
public URL.

It must run as a single replica, since it is one process writing one SQLite
file.

## Backups

`GET /backup.db` on the internal port returns a consistent copy of the
database without its sessions, so a restored backup signs everyone out rather
than reviving a session somebody ended. Every secret in it is a hash. It does
hold names and email addresses, so whatever keeps it should be private.

Account ids are random, so an old backup can be restored without a new account
later being given an id some app already has data under.

After restoring an old one, delete again any account that was deleted since:
the copy still has it, and has lost the note that it went.

## Deleting an account

People can delete their own, and the owner anyone's but their own. Everything
here about the account goes at once, sharing included. Its id, which is random,
is kept for good in a list the apps read every few minutes (`GET /v1/deleted`),
and each deletes whatever it filed under those ids. Because it is always the
whole list, an app that was down catches up, and one restored from an old backup
deletes the data again.

Backups taken before then still hold a copy, and the page says so.
