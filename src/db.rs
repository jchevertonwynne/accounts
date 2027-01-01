//! Accounts, their sessions, and who may see whose data.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use homelab::trace::{OpenTelemetrySpanExt as _, Status};
use r2d2_sqlite::SqliteConnectionManager;
use r2d2_sqlite::rusqlite::{self, Connection, OptionalExtension as _, Row, Transaction, params};
use rusqlite_migration::{M, Migrations};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::Instrument as _;

use crate::apps::Manifest;
use crate::google::Identity;
use crate::passkey::Key;
use crate::secret;

/// Every time is in Unix seconds. Every *_hash is the SHA-256 of a secret
/// that is not stored; see src/secret.rs.
const SCHEMA: &str = "
CREATE TABLE accounts (
	id          TEXT    PRIMARY KEY, -- random, and what apps file data under
	email       TEXT    NOT NULL,    -- as last seen at sign-in; not an identity
	name        TEXT    NOT NULL,    -- what other people see
	owner       INTEGER NOT NULL DEFAULT 0,
	disabled_at INTEGER,
	created_at  INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX idx_accounts_owner ON accounts (owner) WHERE owner = 1;

-- How an account signs in. Its own table so that another way of signing in is
-- another row, and an account is not its Google login.
CREATE TABLE identities (
	provider   TEXT NOT NULL,
	subject    TEXT NOT NULL, -- the provider's permanent id for the person
	account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	PRIMARY KEY (provider, subject)
) STRICT;
CREATE INDEX idx_identities_account ON identities (account_id);

-- Links that create an account. Deleted when used or withdrawn.
CREATE TABLE invites (
	id         TEXT    PRIMARY KEY,
	token_hash TEXT    NOT NULL UNIQUE,
	name       TEXT    NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;

-- app NULL is a session with this service; otherwise it is one an app holds,
-- and ends with the one it was made from.
CREATE TABLE sessions (
	token_hash TEXT    PRIMARY KEY,
	account_id TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	app        TEXT,
	parent     TEXT    REFERENCES sessions (token_hash) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_sessions_account ON sessions (account_id);
CREATE INDEX idx_sessions_parent ON sessions (parent);

-- One-time codes an app trades for a session.
CREATE TABLE codes (
	code_hash    TEXT    PRIMARY KEY,
	session      TEXT    NOT NULL REFERENCES sessions (token_hash) ON DELETE CASCADE,
	app          TEXT    NOT NULL,
	redirect_uri TEXT    NOT NULL,
	challenge    TEXT    NOT NULL,
	expires_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_codes_session ON codes (session);

-- What each app last declared about itself, and what it keeps on an account.
CREATE TABLE manifests (
	app      TEXT PRIMARY KEY,
	manifest TEXT NOT NULL
) STRICT;
CREATE TABLE settings (
	app        TEXT NOT NULL,
	account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	settings   TEXT NOT NULL,
	PRIMARY KEY (app, account_id)
) STRICT;

-- Links that give an existing account a role over somebody's data. Deleted
-- when used or withdrawn.
CREATE TABLE shares (
	id         TEXT    PRIMARY KEY,
	token_hash TEXT    NOT NULL UNIQUE,
	app        TEXT    NOT NULL,
	subject    TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	role       TEXT    NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_shares_subject ON shares (subject);

-- subject's data in app, open to grantee as role.
CREATE TABLE grants (
	id         TEXT    PRIMARY KEY,
	app        TEXT    NOT NULL,
	subject    TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	grantee    TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	role       TEXT    NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE (app, subject, grantee),
	CHECK (subject <> grantee)
) STRICT;
CREATE INDEX idx_grants_subject ON grants (subject);
CREATE INDEX idx_grants_grantee ON grants (grantee);
";

/// Accounts that have been deleted, for good: only the id, which is random and
/// by then means nothing to anyone. Apps delete what they filed under it, and
/// it is kept so that one restored from an old backup does so again.
const DELETED: &str = "
CREATE TABLE deleted (
	id         TEXT    PRIMARY KEY,
	deleted_at INTEGER NOT NULL
) STRICT;
";

/// Who knows whom, and roles waiting for a yes. Before this, a role was offered
/// by a link of its own; those links are dropped, and whoever had shared with
/// each other is connected. So is everyone with the owner, who invited them.
const CONNECTIONS: &str = "
CREATE TABLE connections (
	a          TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	b          TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (a, b),
	CHECK (a < b) -- each pair once
) STRICT;
CREATE INDEX idx_connections_b ON connections (b);
INSERT INTO connections
	SELECT min(subject, grantee), max(subject, grantee), min(created_at) FROM grants GROUP BY 1, 2;
INSERT OR IGNORE INTO connections
	SELECT min(o.id, x.id), max(o.id, x.id), x.created_at
	FROM accounts o JOIN accounts x ON x.owner = 0 WHERE o.owner = 1;

-- Links that connect whoever uses one with its account. Deleted when used or
-- withdrawn.
CREATE TABLE links (
	id         TEXT    PRIMARY KEY,
	token_hash TEXT    NOT NULL UNIQUE,
	account_id TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_links_account ON links (account_id);
DROP TABLE shares;

-- A grant that one side has asked for and the other has not agreed to.
CREATE TABLE requests (
	id         TEXT    PRIMARY KEY,
	app        TEXT    NOT NULL,
	subject    TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	grantee    TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	role       TEXT    NOT NULL,
	asker      TEXT    NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE (app, subject, grantee),
	CHECK (subject <> grantee AND asker IN (subject, grantee))
) STRICT;
CREATE INDEX idx_requests_subject ON requests (subject);
CREATE INDEX idx_requests_grantee ON requests (grantee);
";

/// What a link asks of whoever uses it, besides connecting: [`Offer`]s, in JSON.
const OFFERS: &str = "
ALTER TABLE invites ADD COLUMN offers TEXT NOT NULL DEFAULT '[]';
ALTER TABLE links ADD COLUMN offers TEXT NOT NULL DEFAULT '[]';
";

/// How many people each account may invite, and who invited whom. The owner's is
/// not used: they can always. Everyone who
/// was invited before this was invited by the owner, and so was every invite.
const INVITERS: &str = "
ALTER TABLE accounts ADD COLUMN invite_limit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN invited_by TEXT REFERENCES accounts (id) ON DELETE SET NULL;
CREATE INDEX idx_accounts_invited_by ON accounts (invited_by);
UPDATE accounts SET invited_by = (SELECT id FROM accounts WHERE owner = 1) WHERE owner = 0;

-- invite_limit is for the account it will make.
ALTER TABLE invites ADD COLUMN invite_limit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE invites ADD COLUMN invited_by TEXT REFERENCES accounts (id) ON DELETE CASCADE;
CREATE INDEX idx_invites_invited_by ON invites (invited_by);
UPDATE invites SET invited_by = (SELECT id FROM accounts WHERE owner = 1);
";

/// What each account last asked for with a link, to start the next one from;
/// and who has yet to see that somebody said yes to them.
const NEWS: &str = "
ALTER TABLE accounts ADD COLUMN last_offers TEXT NOT NULL DEFAULT '[]';
ALTER TABLE grants ADD COLUMN news_for TEXT;
";

/// Passkeys, and links that let someone who has lost theirs make another. An
/// account that has only ever used passkeys has '' for an email. One link for
/// each account at a time, deleted when used.
const PASSKEYS: &str = "
CREATE TABLE passkeys (
	credential TEXT    PRIMARY KEY, -- what the authenticator calls it
	account_id TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
	public_key BLOB    NOT NULL,
	algorithm  INTEGER NOT NULL,
	name       TEXT    NOT NULL, -- the kind of device it was made on
	created_at INTEGER NOT NULL,
	used_at    INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_passkeys_account ON passkeys (account_id);

CREATE TABLE recoveries (
	account_id TEXT    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
	token_hash TEXT    NOT NULL UNIQUE,
	expires_at INTEGER NOT NULL
) STRICT;
";

/// A step that has shipped is never edited; a change is a new one at the end.
fn migrations() -> Migrations<'static> {
    Migrations::new(vec![
        M::up(SCHEMA),
        M::up(DELETED),
        M::up(CONNECTIONS),
        M::up(OFFERS),
        M::up(INVITERS),
        M::up(NEWS),
        M::up(PASSKEYS),
    ])
}

const MINUTE: i64 = 60;
const DAY: i64 = 24 * 60 * MINUTE;
pub const SESSION_LIFE: i64 = 30 * DAY;
pub const LINK_LIFE: i64 = 7 * DAY;
/// Shorter than an invite: it opens an account that has something in it.
pub const RECOVERY_LIFE: i64 = DAY;
/// Far more than anyone has devices.
const MAX_PASSKEYS: i64 = 20;
/// Only as long as a browser takes to follow a redirect.
const CODE_LIFE: i64 = MINUTE;

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub id: String,
    pub email: String,
    pub name: String,
    pub owner: bool,
    pub disabled: bool,
    /// How many people they may invite; for the owner, who may always, 0.
    pub invite_limit: i64,
    /// The id of whoever invited them, if they are still here.
    pub invited_by: Option<String>,
}

impl Account {
    pub fn invites(&self) -> bool {
        self.owner || self.invite_limit > 0
    }
}

fn account(r: &Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: r.get("id")?,
        email: r.get("email")?,
        name: r.get("name")?,
        owner: r.get("owner")?,
        disabled: r.get::<_, Option<i64>>("disabled_at")?.is_some(),
        invite_limit: r.get("invite_limit")?,
        invited_by: r.get("invited_by")?,
    })
}

/// How a sign-in ended.
#[derive(Debug, PartialEq)]
pub enum SignIn {
    /// The new session's secret, for the cookie.
    Ok(String),
    /// Nobody with an account, and no invite. Nothing was stored.
    NoAccount,
    /// An invite that was used, withdrawn, expired or never existed.
    BadInvite,
    Disabled,
}

/// A passkey, to whoever it belongs to.
#[derive(Debug, PartialEq)]
pub struct Passkey {
    pub credential: String,
    pub name: String,
    pub created_at: i64,
    pub used_at: i64,
}

/// How an account can be signed in to.
#[derive(Debug, PartialEq)]
pub struct Ways {
    pub google: bool,
    pub passkeys: Vec<Passkey>,
}

/// What lets somebody who is not signed in make a passkey, by its secret.
pub enum Ticket {
    Invite(String),
    Recovery(String),
}

/// A role a link will ask for once it is used, seen from whoever made it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Offer {
    pub app: String,
    pub role: String,
    /// Whether it is over the data of whoever made the link.
    pub give: bool,
}

/// One that somebody has asked for, seen from whoever is to answer.
#[derive(Debug, PartialEq)]
pub struct Waiting {
    pub id: String,
    pub from: Person,
    pub offer: Offer,
}

fn offers(r: &Row) -> rusqlite::Result<Vec<Offer>> {
    let json: String = r.get("offers")?;
    serde_json::from_str(&json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// Those of someone disabled do not work.
const SELECT_INVITES: &str = "SELECT i.*, b.name AS by_name
     FROM invites i JOIN accounts b ON b.id = i.invited_by AND b.disabled_at IS NULL";

/// An unused invite.
#[derive(Debug, PartialEq)]
pub struct Invite {
    pub id: String,
    pub name: String,
    /// Whose it is, whom the new account is connected with.
    pub by: Person,
    /// How many people the new account may invite in turn.
    pub invite_limit: i64,
    pub offers: Vec<Offer>,
    pub expires_at: i64,
}

/// A role over `subject`'s data in `app`, given to `grantee`.
#[derive(Debug, PartialEq)]
pub struct Grant {
    pub id: String,
    pub app: String,
    pub role: String,
    pub subject: String,
    pub grantee: String,
}

fn grant(r: &Row) -> rusqlite::Result<Grant> {
    Ok(Grant {
        id: r.get("id")?,
        app: r.get("app")?,
        role: r.get("role")?,
        subject: r.get("subject")?,
        grantee: r.get("grantee")?,
    })
}

fn person(r: &Row) -> rusqlite::Result<Person> {
    Ok(Person {
        id: r.get("id")?,
        name: r.get("name")?,
    })
}

/// A link to connect with someone, that has not been used.
pub struct ConnectLink {
    pub id: String,
    pub expires_at: i64,
}

/// Everything the account pages show.
pub struct Overview {
    /// Everyone this account is connected with, by name.
    pub people: Vec<Person>,
    /// Both ways: what it has given and what it was given.
    pub grants: Vec<Grant>,
    /// What it has asked for and has no answer to.
    pub asked: Vec<Grant>,
    pub links: Vec<ConnectLink>,
    /// The owner's alone; empty for anyone else.
    pub accounts: Vec<Account>,
    /// This account's own; every one, for the owner.
    pub invites: Vec<Invite>,
    /// How many of its invites each of `accounts` has used, or for anyone but
    /// the owner, this one.
    pub invited: BTreeMap<String, i64>,
}

/// Something two people share in one app, or that one has asked the other for,
/// as one of them sees it.
#[derive(Debug, PartialEq, Serialize)]
pub struct Shared {
    pub id: String,
    /// The other one.
    pub person: Person,
    pub role: String,
    /// Whether it is over the viewer's own data.
    pub give: bool,
    pub state: State,
    /// Agreed to by the other one since the viewer asked, and not yet
    /// [`Db::seen`].
    pub fresh: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    On,
    /// The viewer asked, and has no answer.
    Asked,
    /// The other one asked, and it is the viewer's to answer.
    Asking,
}

/// What came of [`Db::ask`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Asked {
    Sent,
    /// The two are not connected.
    Strangers,
    /// They have just that already, or one of them is waiting for the other to
    /// say yes to it.
    Already,
}

/// What an app is told about the person behind a session.
#[derive(Debug, PartialEq, Serialize)]
pub struct Caller {
    pub account: Person,
    /// Runs this service. For an app deciding who its existing data belongs
    /// to; it carries no right to anybody else's.
    pub owner: bool,
    pub settings: Map<String, Value>,
    /// Everyone they are connected with, whom an app may offer to share
    /// something of its own with. It opens nothing.
    pub people: Vec<Person>,
    /// The other accounts whose data in this app the caller may use, and how.
    pub access: Vec<Access>,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Person {
    pub id: String,
    pub name: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Access {
    pub account: Person,
    pub role: String,
    pub can: BTreeSet<String>,
}

/// The database. One connection: SQLite takes one writer at a time, and
/// queuing behind a single connection is simpler than retrying SQLITE_BUSY.
/// Queries run on a blocking thread.
#[derive(Clone)]
pub struct Db {
    pool: r2d2::Pool<SqliteConnectionManager>,
}

impl Db {
    pub fn open(path: impl AsRef<Path>) -> Result<Db> {
        let manager = SqliteConnectionManager::file(path.as_ref()).with_init(|c| {
            c.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA busy_timeout = 5000;
                 PRAGMA foreign_keys = ON;
                 -- Overwrite what is deleted, not just unlink it.
                 PRAGMA secure_delete = ON;",
            )
        });
        let pool = r2d2::Pool::builder()
            .max_size(1)
            .build(manager)
            .context("open sqlite")?;
        migrations()
            .to_latest(&mut *pool.get()?)
            .context("migrate")?;
        Ok(Db { pool })
    }

    /// Runs `f` in a transaction on a blocking thread, in an `op` span of its
    /// own. An error rolls it back.
    async fn run<T: Send + 'static>(
        &self,
        op: &'static str,
        f: impl FnOnce(&Transaction) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let span = tracing::info_span!("db", otel.name = op, db.system = "sqlite");
        let pool = self.pool.clone();
        let result = tokio::task::spawn_blocking(move || {
            let mut conn = pool.get()?;
            let tx = conn.transaction()?;
            let value = f(&tx)?;
            tx.commit()?;
            Ok(value)
        })
        .instrument(span.clone())
        .await
        .map_err(|e| anyhow!("database task: {e}"))
        .and_then(|r| r);
        if let Err(err) = &result {
            span.set_status(Status::error(format!("{err:#}")));
        }
        result
    }

    /// Makes sure there is an owner, who can invite everyone else. The first
    /// Google sign-in with `email` claims the account, and from then on it
    /// belongs to that Google login and `email` is ignored. Until then the
    /// address can still be corrected.
    pub async fn seed_owner(&self, email: &str, now: i64) -> Result<()> {
        let email = homelab::access::normalize_email(email);
        self.run("db.SeedOwner", move |c| {
            let claimed: Option<bool> = c
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM identities WHERE account_id = accounts.id)
                     FROM accounts WHERE owner = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if claimed == Some(true) {
                return Ok(());
            }
            anyhow::ensure!(
                email.contains('@'),
                "nobody owns this yet: pass --owner-email"
            );
            if claimed.is_some() {
                c.execute(
                    "UPDATE accounts SET email = ?1, name = ?2 WHERE owner = 1",
                    params![email, name_from(&email)],
                )?;
            } else {
                c.execute(
                    "INSERT INTO accounts (id, email, name, owner, created_at) VALUES (?, ?, ?, 1, ?)",
                    params![secret::id(), email, name_from(&email), now],
                )?;
            }
            Ok(())
        })
        .await
    }

    /// Signs in whoever `provider` says `who` is, creating their account if
    /// `invite` allows it.
    pub async fn sign_in(
        &self,
        provider: &'static str,
        who: Identity,
        invite: Option<String>,
        now: i64,
    ) -> Result<SignIn> {
        self.run("db.SignIn", move |c| {
            purge(c, now)?;
            let known: Option<(String, bool)> = c
                .query_row(
                    "SELECT a.id, a.disabled_at IS NOT NULL
                     FROM identities i JOIN accounts a ON a.id = i.account_id
                     WHERE i.provider = ? AND i.subject = ?",
                    [provider, &who.subject],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let id = match known {
                Some((_, true)) => return Ok(SignIn::Disabled),
                // An invite they opened anyway is left for whoever it was for.
                Some((id, false)) => {
                    c.execute(
                        "UPDATE accounts SET email = ? WHERE id = ?",
                        [&who.email, &id],
                    )?;
                    id
                }
                None => {
                    let id = match (claim_owner(c, &who.email)?, invite) {
                        (Some(id), _) => id,
                        (None, None) => return Ok(SignIn::NoAccount),
                        (None, Some(token)) => match accept_invite(c, &token, &who.email, now)? {
                            Some(id) => id,
                            None => return Ok(SignIn::BadInvite),
                        },
                    };
                    c.execute(
                        "INSERT INTO identities (provider, subject, account_id) VALUES (?, ?, ?)",
                        [provider, &who.subject, &id],
                    )?;
                    id
                }
            };
            Ok(SignIn::Ok(new_session(c, &id, now)?))
        })
        .await
    }

    /// The passkey an authenticator calls `credential`, to check a signature
    /// with before [`Db::sign_in_with`].
    pub async fn passkey(&self, credential: String) -> Result<Option<Key>> {
        self.run("db.GetPasskey", move |c| {
            Ok(c.query_row(
                "SELECT credential, public_key, algorithm FROM passkeys WHERE credential = ?",
                [credential],
                |r| {
                    Ok(Key {
                        credential: r.get(0)?,
                        public_key: r.get(1)?,
                        algorithm: r.get(2)?,
                    })
                },
            )
            .optional()?)
        })
        .await
    }

    /// Signs in whoever has the passkey `credential`, which they have proved.
    pub async fn sign_in_with(&self, credential: String, now: i64) -> Result<SignIn> {
        self.run("db.SignInWithPasskey", move |c| {
            purge(c, now)?;
            let known: Option<(String, bool)> = c
                .query_row(
                    "SELECT a.id, a.disabled_at IS NOT NULL
                     FROM passkeys p JOIN accounts a ON a.id = p.account_id
                     WHERE p.credential = ?",
                    [&credential],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let id = match known {
                None => return Ok(SignIn::NoAccount),
                Some((_, true)) => return Ok(SignIn::Disabled),
                Some((id, false)) => id,
            };
            c.execute(
                "UPDATE passkeys SET used_at = ? WHERE credential = ?",
                params![now, credential],
            )?;
            Ok(SignIn::Ok(new_session(c, &id, now)?))
        })
        .await
    }

    /// Gives an account another passkey. False if it has too many.
    pub async fn add_passkey(
        &self,
        account: String,
        key: Key,
        name: &'static str,
        now: i64,
    ) -> Result<bool> {
        self.run("db.AddPasskey", move |c| {
            add_passkey(c, &account, &key, name, now)
        })
        .await
    }

    /// Uses `ticket` up on a new passkey, and signs in with it: to a new
    /// account, or back in to the one it is for.
    pub async fn redeem(
        &self,
        ticket: Ticket,
        key: Key,
        name: &'static str,
        now: i64,
    ) -> Result<SignIn> {
        self.run("db.RedeemForPasskey", move |c| {
            purge(c, now)?;
            let id = match ticket {
                Ticket::Invite(token) => accept_invite(c, &token, "", now)?,
                Ticket::Recovery(token) => {
                    let to = find_recovery(c, &token, now)?;
                    c.execute(
                        "DELETE FROM recoveries WHERE token_hash = ?",
                        [secret::hash(&token)],
                    )?;
                    to.map(|a| a.id)
                }
            };
            let Some(id) = id else {
                return Ok(SignIn::BadInvite);
            };
            anyhow::ensure!(add_passkey(c, &id, &key, name, now)?, "too many passkeys");
            Ok(SignIn::Ok(new_session(c, &id, now)?))
        })
        .await
    }

    pub async fn ways(&self, account: String) -> Result<Ways> {
        self.run("db.GetWays", move |c| ways(c, &account)).await
    }

    /// Takes a passkey away from its account. False if it is not there, or is
    /// the only way in.
    pub async fn remove_passkey(&self, account: String, credential: String) -> Result<bool> {
        self.run("db.RemovePasskey", move |c| {
            let ways = ways(c, &account)?;
            if !ways.google && ways.passkeys.len() < 2 {
                return Ok(false);
            }
            Ok(c.execute(
                "DELETE FROM passkeys WHERE credential = ? AND account_id = ?",
                [credential, account],
            )? > 0)
        })
        .await
    }

    /// Returns the secret for a link back in to an account, for somebody who
    /// has lost every way they had. It replaces any before it. None for the
    /// owner, a disabled account, and one that is not there.
    pub async fn create_recovery(&self, account: String, now: i64) -> Result<Option<String>> {
        self.run("db.CreateRecovery", move |c| {
            let token = secret::token();
            let made = c.execute(
                "INSERT OR REPLACE INTO recoveries (account_id, token_hash, expires_at)
                 SELECT id, ?, ? FROM accounts
                 WHERE id = ? AND owner = 0 AND disabled_at IS NULL",
                params![secret::hash(&token), now + RECOVERY_LIFE, account],
            )?;
            Ok((made > 0).then_some(token))
        })
        .await
    }

    /// Whose account a link leads back in to.
    pub async fn recovery(&self, token: String, now: i64) -> Result<Option<Account>> {
        self.run("db.GetRecovery", move |c| {
            Ok(find_recovery(c, &token, now)?)
        })
        .await
    }

    /// The account a browser's session with this service belongs to.
    pub async fn session(&self, token: String, now: i64) -> Result<Option<Account>> {
        self.run("db.GetSession", move |c| {
            Ok(c.query_row(
                "SELECT a.* FROM sessions s JOIN accounts a ON a.id = s.account_id
                 WHERE s.token_hash = ? AND s.app IS NULL AND s.expires_at > ?
                   AND a.disabled_at IS NULL",
                params![secret::hash(&token), now],
                account,
            )
            .optional()?)
        })
        .await
    }

    /// Ends one session, and those apps made from it.
    pub async fn sign_out(&self, token: String) -> Result<()> {
        self.run("db.SignOut", move |c| {
            c.execute(
                "DELETE FROM sessions WHERE token_hash = ? AND app IS NULL",
                [secret::hash(&token)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn sign_out_everywhere(&self, account: String) -> Result<()> {
        self.run("db.SignOutEverywhere", move |c| {
            c.execute("DELETE FROM sessions WHERE account_id = ?", [account])?;
            Ok(())
        })
        .await
    }

    pub async fn rename(&self, account: String, name: String) -> Result<()> {
        self.run("db.RenameAccount", move |c| {
            c.execute("UPDATE accounts SET name = ? WHERE id = ?", [name, account])?;
            Ok(())
        })
        .await
    }

    /// Shuts an account out, everywhere at once, or lets it back in. Its data
    /// and grants stay. The owner's cannot be disabled: nobody could undo it.
    pub async fn set_disabled(&self, account: String, disabled: bool, now: i64) -> Result<bool> {
        self.run("db.SetDisabled", move |c| {
            let changed = c.execute(
                "UPDATE accounts SET disabled_at = ? WHERE id = ? AND owner = 0",
                params![disabled.then_some(now), account],
            )?;
            if changed > 0 && disabled {
                c.execute("DELETE FROM sessions WHERE account_id = ?", [account])?;
            }
            Ok(changed > 0)
        })
        .await
    }

    pub async fn account(&self, id: String) -> Result<Option<Account>> {
        self.run("db.GetAccount", move |c| {
            Ok(
                c.query_row("SELECT * FROM accounts WHERE id = ?", [id], account)
                    .optional()?,
            )
        })
        .await
    }

    /// Removes an account and everything here about it: how it signs in, its
    /// sessions, settings and links, and what it shared or was shared. The
    /// apps find out from [`Db::deleted`]. False for the owner's, without
    /// which nobody could be invited, and for one that is not there.
    pub async fn delete_account(&self, id: String, now: i64) -> Result<bool> {
        self.run("db.DeleteAccount", move |c| {
            // The rest goes with it, by ON DELETE CASCADE.
            let gone = c.execute("DELETE FROM accounts WHERE id = ? AND owner = 0", [&id])? > 0;
            if gone {
                c.execute(
                    "INSERT INTO deleted (id, deleted_at) VALUES (?, ?)",
                    params![id, now],
                )?;
            }
            Ok(gone)
        })
        .await
    }

    /// Every account ever deleted. Never one that exists: an app deletes data
    /// on the strength of this.
    pub async fn deleted(&self) -> Result<Vec<String>> {
        self.run("db.ListDeleted", move |c| {
            Ok(c.prepare(
                "SELECT id FROM deleted WHERE id NOT IN (SELECT id FROM accounts)
                 ORDER BY deleted_at, id",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Returns the secret for a link that makes an account, connected with
    /// `by`. None if they have invited as many as they may.
    pub async fn create_invite(
        &self,
        by: Account,
        name: String,
        invite_limit: i64,
        offers: Vec<Offer>,
        now: i64,
    ) -> Result<Option<String>> {
        self.run("db.CreateInvite", move |c| {
            remember(c, &by.id, &offers)?;
            let room = by.owner || invited(c, &by.id, now)? < by.invite_limit;
            if !room {
                return Ok(None);
            }
            let token = secret::token();
            c.execute(
                "INSERT INTO invites
                     (id, token_hash, name, offers, expires_at, invited_by, invite_limit)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![
                    secret::id(),
                    secret::hash(&token),
                    name,
                    serde_json::to_string(&offers)?,
                    now + LINK_LIFE,
                    by.id,
                    invite_limit
                ],
            )?;
            Ok(Some(token))
        })
        .await
    }

    /// What this account's last link asked for.
    pub async fn last_offers(&self, account: String) -> Result<Vec<Offer>> {
        self.run("db.GetLastOffers", move |c| {
            Ok(c.query_row(
                "SELECT last_offers AS offers FROM accounts WHERE id = ?",
                [account],
                offers,
            )?)
        })
        .await
    }

    pub async fn invite(&self, token: String, now: i64) -> Result<Option<Invite>> {
        self.run("db.GetInvite", move |c| Ok(find_invite(c, &token, now)?))
            .await
    }

    /// Withdraws `by`'s own, or for the owner anybody's.
    pub async fn withdraw_invite(&self, id: String, by: Account) -> Result<bool> {
        self.run("db.WithdrawInvite", move |c| {
            Ok(c.execute(
                "DELETE FROM invites WHERE id = ? AND (? OR invited_by = ?)",
                params![id, by.owner, by.id],
            )? > 0)
        })
        .await
    }

    /// Sets how many people an account may invite. Whoever it already invited
    /// stays, but if there is no longer room for all of its unused invites, the
    /// newest are withdrawn.
    pub async fn set_invite_limit(&self, account: String, limit: i64, now: i64) -> Result<bool> {
        self.run("db.SetInviteLimit", move |c| {
            let changed = c.execute(
                "UPDATE accounts SET invite_limit = ? WHERE id = ? AND owner = 0",
                params![limit, account],
            )?;
            if changed > 0 {
                c.execute(
                    "DELETE FROM invites WHERE id IN (
                         SELECT id FROM invites WHERE invited_by = ?1 AND expires_at > ?3
                         ORDER BY expires_at, id
                         LIMIT -1 OFFSET max(0, ?2 - (
                             SELECT count(*) FROM accounts WHERE invited_by = ?1)))",
                    params![account, limit, now],
                )?;
            }
            Ok(changed > 0)
        })
        .await
    }

    /// Returns the secret for a link that connects `account` with whoever uses
    /// it.
    pub async fn create_link(
        &self,
        account: String,
        offers: Vec<Offer>,
        now: i64,
    ) -> Result<String> {
        self.run("db.CreateLink", move |c| {
            remember(c, &account, &offers)?;
            let token = secret::token();
            c.execute(
                "INSERT INTO links (id, token_hash, account_id, offers, expires_at)
                 VALUES (?, ?, ?, ?, ?)",
                params![
                    secret::id(),
                    secret::hash(&token),
                    account,
                    serde_json::to_string(&offers)?,
                    now + LINK_LIFE
                ],
            )?;
            Ok(token)
        })
        .await
    }

    /// Whose link it is, and what it will ask for.
    pub async fn link(&self, token: String, now: i64) -> Result<Option<(Person, Vec<Offer>)>> {
        self.run("db.GetLink", move |c| Ok(find_link(c, &token, now)?))
            .await
    }

    /// Uses up a link, and asks what it was to ask. False if it is not one `account` can use, which
    /// includes their own.
    pub async fn accept_link(&self, token: String, account: String, now: i64) -> Result<bool> {
        self.run("db.AcceptLink", move |c| {
            let Some((from, offers)) = find_link(c, &token, now)?.filter(|(p, _)| p.id != account)
            else {
                return Ok(false);
            };
            c.execute(
                "DELETE FROM links WHERE token_hash = ?",
                [secret::hash(&token)],
            )?;
            connect(c, &from.id, &account, now)?;
            request_all(c, offers, &from.id, &account, now)?;
            Ok(true)
        })
        .await
    }

    pub async fn withdraw_link(&self, id: String, account: String) -> Result<bool> {
        self.run("db.WithdrawLink", move |c| {
            Ok(c.execute(
                "DELETE FROM links WHERE id = ? AND account_id = ?",
                [id, account],
            )? > 0)
        })
        .await
    }

    /// Ends a connection from either side, and with it every role either gave
    /// the other or was asked for.
    pub async fn disconnect(&self, account: String, other: String) -> Result<bool> {
        self.run("db.Disconnect", move |c| {
            for table in ["grants", "requests"] {
                c.execute(
                    &format!(
                        "DELETE FROM {table} WHERE (subject = ?1 AND grantee = ?2)
                             OR (subject = ?2 AND grantee = ?1)"
                    ),
                    [&account, &other],
                )?;
            }
            Ok(c.execute(
                "DELETE FROM connections WHERE a = min(?1, ?2) AND b = max(?1, ?2)",
                [account, other],
            )? > 0)
        })
        .await
    }

    /// Asks the other side of `g`, whose id is ignored, to agree to it.
    /// Replaces what either had asked before about the same app and data, if it
    /// was for another role.
    pub async fn ask(&self, g: Grant, asker: String, now: i64) -> Result<Asked> {
        self.run("db.Ask", move |c| {
            let connected: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM connections WHERE a = min(?1, ?2) AND b = max(?1, ?2))",
                [&g.subject, &g.grantee],
                |r| r.get(0),
            )?;
            if !connected {
                return Ok(Asked::Strangers);
            }
            Ok(match request(c, &g, &asker, now)? {
                true => Asked::Sent,
                false => Asked::Already,
            })
        })
        .await
    }

    /// What others have asked `account` for, in every app.
    pub async fn waiting(&self, account: String) -> Result<Vec<Waiting>> {
        self.run("db.ListWaiting", move |c| {
            Ok(c.prepare(
                "SELECT r.id AS rid, r.app, r.role, r.subject <> ?1 AS give, x.id, x.name
                 FROM requests r JOIN accounts x ON x.id = r.asker
                 WHERE (r.subject = ?1 OR r.grantee = ?1) AND r.asker <> ?1
                   AND x.disabled_at IS NULL
                 ORDER BY x.name COLLATE NOCASE, x.id, r.app, give",
            )?
            .query_map([&account], |r| {
                Ok(Waiting {
                    id: r.get("rid")?,
                    from: person(r)?,
                    offer: Offer {
                        app: r.get("app")?,
                        role: r.get("role")?,
                        give: r.get("give")?,
                    },
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Answers several requests at once, each an id and whether it is a yes.
    /// One that has gone since is passed over.
    pub async fn answer(
        &self,
        answers: Vec<(String, bool)>,
        account: String,
        now: i64,
    ) -> Result<()> {
        self.run("db.AnswerRequests", move |c| {
            for (id, yes) in answers {
                let Some((g, asker)) = take_request(c, &id, &account, None)? else {
                    continue;
                };
                if yes {
                    give(c, g, asker, now)?;
                }
            }
            Ok(())
        })
        .await
    }

    /// Agrees to a request in `app`. Only whoever was asked can.
    pub async fn accept(&self, app: String, id: String, account: String, now: i64) -> Result<bool> {
        self.run("db.AcceptRequest", move |c| {
            let Some((g, asker)) = take_request(c, &id, &account, Some(&app))? else {
                return Ok(false);
            };
            give(c, g, asker, now)?;
            Ok(true)
        })
        .await
    }

    /// Ends one line of [`Db::sharing`], from either side: a role, a no to
    /// being asked for one, or a change of mind.
    pub async fn end_sharing(&self, app: String, id: String, account: String) -> Result<bool> {
        self.run("db.EndSharing", move |c| {
            let mut ended = 0;
            for table in ["grants", "requests"] {
                ended += c.execute(
                    &format!(
                        "DELETE FROM {table}
                         WHERE id = ?1 AND app = ?3 AND (subject = ?2 OR grantee = ?2)"
                    ),
                    [&id, &account, &app],
                )?;
            }
            Ok(ended > 0)
        })
        .await
    }

    /// What `account` shares in `app`, and has asked for or been asked for.
    pub async fn sharing(&self, app: String, account: String) -> Result<Vec<Shared>> {
        self.run("db.Sharing", move |c| {
            Ok(c.prepare(
                "SELECT s.id AS sid, s.role, s.subject = ?2 AS give, s.asker,
                        s.news_for IS ?2 AS fresh, x.id, x.name
                 FROM (SELECT id, app, subject, grantee, role, NULL AS asker, news_for FROM grants
                       UNION ALL
                       SELECT id, app, subject, grantee, role, asker, NULL FROM requests) s
                 JOIN accounts x ON x.id = iif(s.subject = ?2, s.grantee, s.subject)
                 WHERE s.app = ?1 AND (s.subject = ?2 OR s.grantee = ?2)
                   AND x.disabled_at IS NULL
                 ORDER BY s.asker IS NULL, x.name COLLATE NOCASE, x.id, give DESC",
            )?
            .query_map([&app, &account], |r| {
                Ok(Shared {
                    id: r.get("sid")?,
                    person: person(r)?,
                    role: r.get("role")?,
                    give: r.get("give")?,
                    state: match r.get::<_, Option<String>>("asker")? {
                        None => State::On,
                        Some(asker) if asker == account => State::Asked,
                        Some(_) => State::Asking,
                    },
                    fresh: r.get("fresh")?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Notes that `account` knows its request was agreed to.
    pub async fn seen(&self, app: String, id: String, account: String) -> Result<bool> {
        self.run("db.SeenGrant", move |c| {
            Ok(c.execute(
                "UPDATE grants SET news_for = NULL WHERE id = ? AND app = ? AND news_for = ?",
                [id, app, account],
            )? > 0)
        })
        .await
    }

    /// Ends a grant, from either side.
    pub async fn revoke_grant(&self, id: String, account: String) -> Result<bool> {
        self.run("db.RevokeGrant", move |c| {
            Ok(c.execute(
                "DELETE FROM grants WHERE id = ?1 AND (subject = ?2 OR grantee = ?2)",
                [id, account],
            )? > 0)
        })
        .await
    }

    pub async fn overview(&self, account_: Account, now: i64) -> Result<Overview> {
        self.run("db.Overview", move |c| {
            let mut overview = Overview {
                people: c
                    .prepare(&format!("{SELECT_PEOPLE} {BY_NAME}"))?
                    .query_map([&account_.id], person)?
                    .collect::<rusqlite::Result<_>>()?,
                grants: c
                    .prepare(
                        "SELECT * FROM grants WHERE subject = ?1 OR grantee = ?1 ORDER BY app",
                    )?
                    .query_map([&account_.id], grant)?
                    .collect::<rusqlite::Result<_>>()?,
                asked: c
                    .prepare("SELECT * FROM requests WHERE asker = ?1 ORDER BY app")?
                    .query_map([&account_.id], grant)?
                    .collect::<rusqlite::Result<_>>()?,
                links: c
                    .prepare(
                        "SELECT id, expires_at FROM links WHERE account_id = ? AND expires_at > ?
                         ORDER BY expires_at",
                    )?
                    .query_map(params![account_.id, now], |r| {
                        Ok(ConnectLink {
                            id: r.get(0)?,
                            expires_at: r.get(1)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?,
                accounts: vec![],
                invited: BTreeMap::new(),
                invites: c
                    .prepare(&format!(
                        "{SELECT_INVITES} WHERE i.expires_at > ?1 AND (?2 OR i.invited_by = ?3)
                         ORDER BY i.expires_at"
                    ))?
                    .query_map(params![now, account_.owner, account_.id], invite)?
                    .collect::<rusqlite::Result<_>>()?,
            };
            if account_.owner {
                overview.accounts = c
                    .prepare("SELECT * FROM accounts ORDER BY created_at, name")?
                    .query_map([], account)?
                    .collect::<rusqlite::Result<_>>()?;
            }
            let ids = overview.accounts.iter().map(|a| &a.id);
            for id in ids.chain([&account_.id]) {
                overview.invited.insert(id.clone(), invited(c, id, now)?);
            }
            Ok(overview)
        })
        .await
    }

    /// A one-time code that lets `app` make a session from this one.
    pub async fn create_code(
        &self,
        session: String,
        app: String,
        redirect_uri: String,
        challenge: String,
        now: i64,
    ) -> Result<String> {
        self.run("db.CreateCode", move |c| {
            let code = secret::token();
            c.execute(
                "INSERT INTO codes (code_hash, session, app, redirect_uri, challenge, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    secret::hash(&code),
                    secret::hash(&session),
                    app,
                    redirect_uri,
                    challenge,
                    now + CODE_LIFE
                ],
            )?;
            Ok(code)
        })
        .await
    }

    /// Trades a code for an app's own session. The code is spent whether or
    /// not the rest matches: a wrong guess at the rest gets no second try.
    pub async fn redeem_code(
        &self,
        app: String,
        code: String,
        redirect_uri: String,
        verifier: String,
        now: i64,
    ) -> Result<Option<(String, Caller)>> {
        self.run("db.RedeemCode", move |c| {
            struct Code {
                session: String,
                app: String,
                redirect_uri: String,
                challenge: String,
                expires_at: i64,
            }
            let found = c
                .query_row(
                    "DELETE FROM codes WHERE code_hash = ?
                     RETURNING session, app, redirect_uri, challenge, expires_at",
                    [secret::hash(&code)],
                    |r| {
                        Ok(Code {
                            session: r.get(0)?,
                            app: r.get(1)?,
                            redirect_uri: r.get(2)?,
                            challenge: r.get(3)?,
                            expires_at: r.get(4)?,
                        })
                    },
                )
                .optional()?
                .filter(|code| {
                    code.app == app
                        && code.redirect_uri == redirect_uri
                        && code.challenge == secret::challenge(&verifier)
                        && code.expires_at > now
                });
            let Some(code) = found else {
                return Ok(None);
            };
            let token = secret::token();
            c.execute(
                "INSERT INTO sessions (token_hash, account_id, app, parent, expires_at)
                 SELECT ?, account_id, ?, token_hash, expires_at
                 FROM sessions WHERE token_hash = ?",
                params![secret::hash(&token), app, code.session],
            )?;
            Ok(find_caller(c, &app, &token, now)?.map(|caller| (token, caller)))
        })
        .await
    }

    /// Who is behind a session `app` holds. None for one that has ended, and
    /// for one that belongs to another app.
    pub async fn caller(&self, app: String, token: String, now: i64) -> Result<Option<Caller>> {
        self.run("db.GetCaller", move |c| find_caller(c, &app, &token, now))
            .await
    }

    /// Whether `account` may do `permission` to `owner`'s data in `app`: to
    /// their own always, and to someone else's by the role they were given.
    /// Never while either is disabled.
    pub async fn allows(
        &self,
        app: String,
        account: String,
        permission: String,
        owner: String,
    ) -> Result<bool> {
        self.run("db.Allows", move |c| {
            let mut active = c.prepare(
                "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = ? AND disabled_at IS NULL)",
            )?;
            for id in [&account, &owner] {
                if !active.query_row([id], |r| r.get::<_, bool>(0))? {
                    return Ok(false);
                }
            }
            if account == owner {
                return Ok(true);
            }
            let role: Option<String> = c
                .query_row(
                    "SELECT role FROM grants WHERE app = ? AND subject = ? AND grantee = ?",
                    [&app, &owner, &account],
                    |r| r.get(0),
                )
                .optional()?;
            let manifest = find_manifest(c, &app)?.unwrap_or_default();
            Ok(role
                .and_then(|role| manifest.roles.get(&role))
                .is_some_and(|role| role.can.contains(&permission)))
        })
        .await
    }

    pub async fn end_app_session(&self, app: String, token: String) -> Result<()> {
        self.run("db.EndAppSession", move |c| {
            c.execute(
                "DELETE FROM sessions WHERE token_hash = ? AND app = ?",
                [secret::hash(&token), app],
            )?;
            Ok(())
        })
        .await
    }

    /// Replaces the settings `app` keeps on the account behind `token`. The
    /// values must already have been checked. False if the session has ended.
    pub async fn put_settings(
        &self,
        app: String,
        token: String,
        settings: Map<String, Value>,
        now: i64,
    ) -> Result<bool> {
        self.run("db.PutSettings", move |c| {
            let Some(caller) = find_caller(c, &app, &token, now)? else {
                return Ok(false);
            };
            c.execute(
                "INSERT INTO settings (app, account_id, settings) VALUES (?, ?, ?)
                 ON CONFLICT (app, account_id) DO UPDATE SET settings = excluded.settings",
                [app, caller.account.id, serde_json::to_string(&settings)?],
            )?;
            Ok(true)
        })
        .await
    }

    /// The manifest must already have been checked.
    pub async fn put_manifest(&self, app: String, manifest: Manifest) -> Result<()> {
        self.run("db.PutManifest", move |c| {
            c.execute(
                "INSERT INTO manifests (app, manifest) VALUES (?, ?)
                 ON CONFLICT (app) DO UPDATE SET manifest = excluded.manifest",
                [app, serde_json::to_string(&manifest)?],
            )?;
            Ok(())
        })
        .await
    }

    /// What `app` last declared; None before it first has.
    pub async fn manifest(&self, app: String) -> Result<Option<Manifest>> {
        self.run("db.GetManifest", move |c| find_manifest(c, &app))
            .await
    }

    /// A consistent, self-contained copy of the database, without sessions: a
    /// restored backup should not bring back one that was signed out. Nor the
    /// links back in to an account, which may have been used since.
    pub async fn backup(&self) -> Result<Vec<u8>> {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("accounts.db");
            pool.get()?
                .execute("VACUUM INTO ?", [path.to_str().context("temp path")?])
                .context("vacuum into")?;
            let copy = Connection::open(&path)?;
            copy.execute_batch(
                "DELETE FROM codes; DELETE FROM sessions; DELETE FROM recoveries; VACUUM;",
            )
            .context("strip sessions")?;
            copy.close().map_err(|(_, e)| e)?;
            Ok(std::fs::read(&path)?)
        })
        .await
        .map_err(|e| anyhow!("backup task: {e}"))?
    }
}

/// What nobody can use any more.
fn purge(c: &Connection, now: i64) -> rusqlite::Result<()> {
    for table in ["codes", "sessions", "invites", "links", "recoveries"] {
        c.execute(&format!("DELETE FROM {table} WHERE expires_at <= ?"), [now])?;
    }
    Ok(())
}

/// The secret of a new session with this service.
fn new_session(c: &Connection, account: &str, now: i64) -> rusqlite::Result<String> {
    let token = secret::token();
    c.execute(
        "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)",
        params![secret::hash(&token), account, now + SESSION_LIFE],
    )?;
    Ok(token)
}

fn ways(c: &Connection, account: &str) -> Result<Ways> {
    Ok(Ways {
        google: c.query_row(
            "SELECT EXISTS (SELECT 1 FROM identities WHERE account_id = ?)",
            [account],
            |r| r.get(0),
        )?,
        passkeys: c
            .prepare(
                "SELECT credential, name, created_at, used_at FROM passkeys
                 WHERE account_id = ? ORDER BY created_at, credential",
            )?
            .query_map([account], |r| {
                Ok(Passkey {
                    credential: r.get(0)?,
                    name: r.get(1)?,
                    created_at: r.get(2)?,
                    used_at: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?,
    })
}

fn add_passkey(c: &Connection, account: &str, key: &Key, name: &str, now: i64) -> Result<bool> {
    let added = c.execute(
        "INSERT INTO passkeys
             (credential, account_id, public_key, algorithm, name, created_at, used_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6
         WHERE (SELECT count(*) FROM passkeys WHERE account_id = ?2) < ?7",
        params![
            key.credential,
            account,
            key.public_key,
            key.algorithm,
            name,
            now,
            MAX_PASSKEYS
        ],
    )?;
    Ok(added > 0)
}

fn find_recovery(c: &Connection, token: &str, now: i64) -> rusqlite::Result<Option<Account>> {
    c.query_row(
        "SELECT a.* FROM recoveries r JOIN accounts a ON a.id = r.account_id
         WHERE r.token_hash = ? AND r.expires_at > ? AND a.disabled_at IS NULL",
        params![secret::hash(token), now],
        account,
    )
    .optional()
}

/// A name to start with, which the person can change.
fn name_from(email: &str) -> &str {
    email.split('@').next().unwrap_or(email)
}

/// The owner's account, if it is still waiting for its first sign-in and
/// `email` is who it is waiting for.
fn claim_owner(c: &Connection, email: &str) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT id FROM accounts WHERE owner = 1 AND email = ?
         AND NOT EXISTS (SELECT 1 FROM identities WHERE account_id = accounts.id)",
        [email],
        |r| r.get(0),
    )
    .optional()
}

fn invite(r: &Row) -> rusqlite::Result<Invite> {
    Ok(Invite {
        id: r.get("id")?,
        name: r.get("name")?,
        by: Person {
            id: r.get("invited_by")?,
            name: r.get("by_name")?,
        },
        invite_limit: r.get("invite_limit")?,
        offers: offers(r)?,
        expires_at: r.get("expires_at")?,
    })
}

fn find_invite(c: &Connection, token: &str, now: i64) -> rusqlite::Result<Option<Invite>> {
    c.query_row(
        &format!("{SELECT_INVITES} WHERE i.token_hash = ? AND i.expires_at > ?"),
        params![secret::hash(token), now],
        invite,
    )
    .optional()
}

fn remember(c: &Connection, account: &str, offers: &[Offer]) -> Result<()> {
    c.execute(
        "UPDATE accounts SET last_offers = ? WHERE id = ?",
        [&serde_json::to_string(offers)?, account],
    )?;
    Ok(())
}

/// How many invites `account` has used: people who are here, and links that
/// somebody still might use.
fn invited(c: &Connection, account: &str, now: i64) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT (SELECT count(*) FROM accounts WHERE invited_by = ?1)
              + (SELECT count(*) FROM invites WHERE invited_by = ?1 AND expires_at > ?2)",
        params![account, now],
        |r| r.get(0),
    )
}

/// Uses up an invite and creates the account it was for.
fn accept_invite(
    c: &Connection,
    token: &str,
    email: &str,
    now: i64,
) -> rusqlite::Result<Option<String>> {
    let Some(invite) = find_invite(c, token, now)? else {
        return Ok(None);
    };
    c.execute("DELETE FROM invites WHERE id = ?", [&invite.id])?;
    let id = secret::id();
    c.execute(
        "INSERT INTO accounts (id, email, name, created_at, invite_limit, invited_by)
         VALUES (?, ?, ?, ?, ?, ?)",
        params![
            id,
            email,
            invite.name,
            now,
            invite.invite_limit,
            invite.by.id
        ],
    )?;
    connect(c, &invite.by.id, &id, now)?;
    request_all(c, invite.offers, &invite.by.id, &id, now)?;
    Ok(Some(id))
}

/// Removes a request that was `account`'s to answer. With it, who asked.
fn take_request(
    c: &Connection,
    id: &str,
    account: &str,
    app: Option<&str>,
) -> rusqlite::Result<Option<(Grant, String)>> {
    c.query_row(
        "DELETE FROM requests
         WHERE id = ?1 AND (?3 IS NULL OR app = ?3)
           AND asker <> ?2 AND (subject = ?2 OR grantee = ?2)
         RETURNING *",
        params![id, account, app],
        |r| Ok((grant(r)?, r.get("asker")?)),
    )
    .optional()
}

/// One role per person per app: the newest is what they last meant.
fn give(c: &Connection, g: Grant, asker: String, now: i64) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO grants (id, app, subject, grantee, role, created_at, news_for)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (app, subject, grantee)
         DO UPDATE SET role = excluded.role, news_for = excluded.news_for",
        params![
            secret::id(),
            g.app,
            g.subject,
            g.grantee,
            g.role,
            now,
            asker
        ],
    )?;
    Ok(())
}

/// Asks for `g`, unless they have just that or it is waiting for an answer.
fn request(c: &Connection, g: &Grant, asker: &str, now: i64) -> rusqlite::Result<bool> {
    let already: bool = c.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM grants
             WHERE app = ?1 AND subject = ?2 AND grantee = ?3 AND role = ?4
             UNION ALL
             SELECT 1 FROM requests
             WHERE app = ?1 AND subject = ?2 AND grantee = ?3 AND role = ?4)",
        [&g.app, &g.subject, &g.grantee, &g.role],
        |r| r.get(0),
    )?;
    if already {
        return Ok(false);
    }
    // A new row, not a changed one: someone agreeing to the page they
    // have open must not agree to a role swapped in since.
    c.execute(
        "DELETE FROM requests WHERE app = ? AND subject = ? AND grantee = ?",
        [&g.app, &g.subject, &g.grantee],
    )?;
    c.execute(
        "INSERT INTO requests (id, app, subject, grantee, role, asker, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![
            secret::id(),
            g.app,
            g.subject,
            g.grantee,
            g.role,
            asker,
            now
        ],
    )?;
    Ok(true)
}

/// Asks `to` for everything a link of `from`'s was to ask for.
fn request_all(
    c: &Connection,
    offers: Vec<Offer>,
    from: &str,
    to: &str,
    now: i64,
) -> rusqlite::Result<()> {
    for Offer { app, role, give } in offers {
        let (subject, grantee) = if give { (from, to) } else { (to, from) };
        let g = Grant {
            id: String::new(),
            app,
            role,
            subject: subject.into(),
            grantee: grantee.into(),
        };
        request(c, &g, from, now)?;
    }
    Ok(())
}

/// Everyone connected with account ?1.
const SELECT_PEOPLE: &str = "SELECT x.id, x.name FROM connections k
     JOIN accounts x ON x.id = iif(k.a = ?1, k.b, k.a)
     WHERE (k.a = ?1 OR k.b = ?1)";
const BY_NAME: &str = "ORDER BY x.name COLLATE NOCASE, x.id";

fn connect(c: &Connection, one: &str, other: &str, now: i64) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO connections (a, b, created_at) VALUES (min(?1, ?2), max(?1, ?2), ?3)
         ON CONFLICT DO NOTHING",
        params![one, other, now],
    )?;
    Ok(())
}

fn find_link(
    c: &Connection,
    token: &str,
    now: i64,
) -> rusqlite::Result<Option<(Person, Vec<Offer>)>> {
    c.query_row(
        "SELECT a.id, a.name, l.offers FROM links l JOIN accounts a ON a.id = l.account_id
         WHERE l.token_hash = ? AND l.expires_at > ? AND a.disabled_at IS NULL",
        params![secret::hash(token), now],
        |r| Ok((person(r)?, offers(r)?)),
    )
    .optional()
}

fn find_manifest(c: &Connection, app: &str) -> Result<Option<Manifest>> {
    c.query_row("SELECT manifest FROM manifests WHERE app = ?", [app], |r| {
        r.get::<_, String>(0)
    })
    .optional()?
    .map(|raw| serde_json::from_str(&raw).with_context(|| format!("manifest of {app}")))
    .transpose()
}

fn find_caller(c: &Connection, app: &str, token: &str, now: i64) -> Result<Option<Caller>> {
    let found = c
        .query_row(
            "SELECT a.id, a.name, a.owner, s.expires_at, t.settings
             FROM sessions s JOIN accounts a ON a.id = s.account_id
             LEFT JOIN settings t ON t.account_id = a.id AND t.app = s.app
             WHERE s.token_hash = ? AND s.app = ? AND s.expires_at > ?
               AND a.disabled_at IS NULL",
            params![secret::hash(token), app, now],
            |r| {
                Ok((
                    Person {
                        id: r.get(0)?,
                        name: r.get(1)?,
                    },
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((account, owner, expires_at, settings)) = found else {
        return Ok(None);
    };
    let manifest = find_manifest(c, app)?.unwrap_or_default();
    let settings = match settings {
        Some(raw) => serde_json::from_str(&raw).context("stored settings")?,
        None => Map::new(),
    };
    let access = c
        .prepare(
            "SELECT a.id, a.name, g.role FROM grants g JOIN accounts a ON a.id = g.subject
             WHERE g.app = ? AND g.grantee = ? AND a.disabled_at IS NULL ORDER BY a.name, a.id",
        )?
        .query_map([app, &account.id], |r| {
            Ok((
                Person {
                    id: r.get(0)?,
                    name: r.get(1)?,
                },
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        // A role the app no longer declares opens nothing.
        .filter_map(|(account, role)| {
            let can = manifest.roles.get(&role)?.can.clone();
            Some(Access { account, role, can })
        })
        .collect();
    let people = c
        .prepare(&format!(
            "{SELECT_PEOPLE} AND x.disabled_at IS NULL {BY_NAME}"
        ))?
        .query_map([&account.id], person)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(Caller {
        people,
        account,
        owner,
        settings: manifest.resolve_settings(settings),
        access,
        expires_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_valid() {
        migrations().validate().unwrap();
    }

    fn who(subject: &str, email: &str) -> Identity {
        Identity {
            subject: subject.into(),
            email: email.into(),
        }
    }

    async fn sign_in(db: &Db, subject: &str, email: &str) -> SignIn {
        db.sign_in("google", who(subject, email), None, 0)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_owner_is_claimed_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("a.db")).unwrap();
        assert!(db.seed_owner("", 0).await.is_err());
        db.seed_owner("typo@x.com", 0).await.unwrap();
        db.seed_owner(" Me@X.com", 0).await.unwrap();

        assert_eq!(sign_in(&db, "1", "typo@x.com").await, SignIn::NoAccount);
        let SignIn::Ok(token) = sign_in(&db, "2", "me@x.com").await else {
            panic!("the owner could not sign in");
        };
        let owner = db.session(token, 0).await.unwrap().unwrap();
        assert!(owner.owner);

        // Changing the setting afterwards hands nothing over, and neither
        // does somebody else turning up with the address.
        db.seed_owner("other@x.com", 0).await.unwrap();
        db.seed_owner("", 0).await.unwrap();
        assert_eq!(sign_in(&db, "3", "other@x.com").await, SignIn::NoAccount);
        assert_eq!(sign_in(&db, "4", "me@x.com").await, SignIn::NoAccount);
        // The same Google login under a new address is still the owner.
        let SignIn::Ok(token) = sign_in(&db, "2", "new@x.com").await else {
            panic!("a new address locked the owner out");
        };
        let same = db.session(token, 0).await.unwrap().unwrap();
        assert_eq!(
            (same.id, same.email),
            (owner.id.clone(), "new@x.com".into())
        );

        assert!(!db.set_disabled(owner.id, true, 0).await.unwrap());
    }

    #[test]
    fn people_from_before_connections_are_connected() {
        let mut c = Connection::open_in_memory().unwrap();
        migrations().to_version(&mut c, 2).unwrap();
        c.execute_batch(
            "INSERT INTO accounts (id, email, name, owner, created_at) VALUES
                 ('m', 'm', 'Me', 1, 0), ('a', 'a', 'A', 0, 0), ('z', 'z', 'Z', 0, 0);
             INSERT INTO grants VALUES
                 ('1', 'w', 'z', 'a', 'coach', 5), ('2', 'p', 'a', 'z', 'coach', 6);",
        )
        .unwrap();
        migrations().to_latest(&mut c).unwrap();
        let pairs: Vec<(String, String)> = c
            .prepare("SELECT a, b FROM connections ORDER BY a, b")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let want = [("a", "m"), ("a", "z"), ("m", "z")];
        assert_eq!(pairs, want.map(|(a, b)| (a.to_string(), b.to_string())));
    }

    #[test]
    fn invites_from_before_inviters_are_the_owners() {
        let mut c = Connection::open_in_memory().unwrap();
        migrations().to_version(&mut c, 4).unwrap();
        c.execute_batch(
            "INSERT INTO accounts (id, email, name, owner, created_at) VALUES
                 ('m', 'm', 'Me', 1, 0), ('a', 'a', 'A', 0, 0);",
        )
        .unwrap();
        c.execute(
            "INSERT INTO invites (id, token_hash, name, expires_at) VALUES ('i', ?, 'Kim', 9)",
            [secret::hash("t")],
        )
        .unwrap();
        migrations().to_latest(&mut c).unwrap();
        let invite = find_invite(&c, "t", 0).unwrap().unwrap();
        assert_eq!((&*invite.by.id, invite.invite_limit), ("m", 0));
        let by: Vec<Option<String>> = c
            .prepare("SELECT invited_by FROM accounts ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(by, [Some("m".to_string()), None]);
    }

    #[tokio::test]
    async fn a_backup_holds_the_accounts_and_no_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("a.db")).unwrap();
        db.seed_owner("me@x.com", 0).await.unwrap();
        let SignIn::Ok(token) = sign_in(&db, "1", "me@x.com").await else {
            panic!();
        };
        let bytes = db.backup().await.unwrap();
        assert!(bytes.starts_with(b"SQLite format 3\0"));
        let restored = dir.path().join("b.db");
        std::fs::write(&restored, bytes).unwrap();
        let restored = Db::open(restored).unwrap();
        assert_eq!(restored.session(token.clone(), 0).await.unwrap(), None);
        assert!(matches!(
            sign_in(&restored, "1", "me@x.com").await,
            SignIn::Ok(_)
        ));
        assert!(db.session(token, 0).await.unwrap().is_some());
    }
}
