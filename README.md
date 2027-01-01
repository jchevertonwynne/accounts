# accounts

One account for the apps on the k3s cluster described in
[homelab](https://github.com/jchevertonwynne/homelab), served at
<https://accounts.jchevertonwynne.uk>.

An app that is open to the internet uses it to answer two questions: who is
this, and whose data may they use? The data itself (weigh-ins, warm-up plans)
stays in each app, filed under the account's id.

- **Sign-in is with Google or a passkey.** Google is asked only for an email
  address. A passkey is a fingerprint, face or screen lock, and needs no other
  account; someone who has only those has no address here. There are no
  passwords. An account can have several of these, and always keeps one.
- **Losing every way in is the owner's to fix**, with a link, from that person in
  the list of accounts, that makes one new passkey within a day. Whoever opens
  it has the account, so it goes to them alone.
- **Accounts are by invitation.** The owner, or someone the owner lets invite
  people, makes a link, which works once, within 7 days. Only the owner can let
  someone invite, sets how many people they may, sees every account, under whoever invited it, and can disable or delete one. Anyone else who signs in is told they need one, and nothing
  about them is stored.
- **People connect once, then share per app.** Whoever accepts an invite is
  connected with whoever sent it. Any other two people connect with a link one sends
  the other. Connecting shares nothing. After that, in each app, either can ask
  for a role, such as weight-tracker's "coach", over the other's data or for the
  other to have it over theirs, and it takes effect when the other says yes.
  A link can ask for a few of these to start with, so that a coach can set up a
  client in one go: whoever uses it is shown them all once, to agree to or not.
  After that, asking and answering is in the apps. This site shows what is shared, and can
  end it, or the connection and everything with it.
- **Apps declare their own roles and settings.** This service stores them and
  gives them no meaning.

## The first account

`--owner-email` names the owner. The first Google sign-in with that address
claims the account. From then on it belongs to that Google login, and the flag
is ignored: changing it hands nothing over. Until it is claimed, a wrong address
can be corrected by restarting with the right one.

## Notifications

A phone or browser is turned on once, on this site, and is told about every app.
What happens here (someone joins, asks to share or says yes; a passkey or
sign-in link is made) is on by default, and anything an app sends is off until
chosen.

An app lists its kinds of notice in its manifest, and sends one with
`POST /v1/notify`, naming whose data it is about and not whom to tell: a notice
that `needs` a permission goes to whoever has it over that person's data, and one
that does not, to the person. `{name}` in the text becomes their name, which the
app does not have.

The key that signs them is made on the first start and kept beside the database,
as `accounts.push-key`. It and the phones are left out of the backups, so after
restoring one, people turn notifications on again. Signing out turns them off on
that browser.

An iPhone only allows them from a page added to its Home Screen.

## The history

Every change to who can get in and who can see what is kept: invites,
connections, roles asked for, agreed to and ended (from this site or within an
app), accounts disabled or deleted, passkeys, and sign-ins. What people save in
the apps is not in it, nor who looked at it. An entry is written in the same
transaction as its change, and nothing edits one.

The owner sees all of it at `/history`, and anyone else what they did or had done
to them. Sign-ins are kept for 90 days and the rest for a year. Entries hold ids
rather than names, and the few names written down are blanked when an account is
deleted, so that what is left of it is "a deleted account".

It starts from when this was added. Going back to an older backup takes the
history back with it.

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

An app can have someone who is signed in here signed in there without their
pressing anything. While there is a session, this site keeps a cookie called
`accounts-signed-in` for the whole domain above it, which says only that. An
app that sees it, on a page it would otherwise welcome a stranger to, adds
`quiet=true` to `/authorize`: if there is no session after all, the browser
comes straight back with `error` and `state` in place of `code`, rather than
being asked to sign in. Someone who signed out of that app should be left
alone. homelab-rs's `Accounts::sign_in_quietly` does all of this.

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
| `POST /v1/notify` | `{kind, about, title, body, path}` → tell whoever wants to know something about the account `about`; see [Notifications](#notifications) |
| `POST /v1/owns` | `{token, emails}` → `{emails}`, those of them the caller signs in with, for an app with something filed under addresses from before it had accounts |
| `GET /v1/deleted` | → `{accounts}`, the id of every deleted account, whose data the app must delete |
| `POST /v1/sharing` | `{token}` → `{roles, people, sharing}`: what the caller shares in this app, and is waiting to |
| `POST /v1/sharing/ask` | `{token, account, role, give}` → ask someone they are connected with. `give` is for the role to be over the caller's data |
| `POST /v1/sharing/seen` | `{token, id}` → the caller knows that this line of `sharing`, which is `fresh`, was agreed to |
| `POST /v1/sharing/accept` · `/end` | `{token, id}` → agree to one line of `sharing`, or end, refuse or withdraw it. 409 if it has changed |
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
  },
  "notices": {
    "client-quiet": { "label": "A client hasn't weighed in for 3 days", "needs": "entries:read" }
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
  "people": [{ "id": "41ab…", "name": "Sam" }, { "id": "7d03…", "name": "Jo" }],
  "access": [
    { "account": { "id": "41ab…", "name": "Sam" }, "role": "coach", "can": ["entries:read"] }
  ],
  "expires_at": 1798761600
}
```

`access` lists the other people whose data the caller may use in this app.
`people` is everyone they are connected with, for an app that has things to share
one at a time, as `list` does; it opens nothing by itself. An app is never told anyone's email address.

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

Passkeys work there too, in a browser that has them for `localhost`. They belong
to the public URL's hostname: on any other, everyone's stop working.

In production it takes `--google-client-id` and `--google-client-secret-file`
instead. The Google client's redirect address is `/auth/google/callback` on the
public URL.

It must run as a single replica, since it is one process writing one SQLite
file.

## Backups

`GET /backup.db` on the internal port returns a consistent copy of the
database without its sessions, so a restored backup signs everyone out rather
than reviving a session somebody ended. Every secret in it is a hash, and a
passkey's private half never leaves its owner's devices. It does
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

Backups taken before then still hold a copy until they are pruned, after about
three months, and the page says so.
