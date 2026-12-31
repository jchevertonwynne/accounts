//! Accounts, their sessions, and who may see whose data.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use homelab::trace::{OpenTelemetrySpanExt as _, Status};
use r2d2_sqlite::SqliteConnectionManager;
use r2d2_sqlite::rusqlite::{self, Connection, OptionalExtension as _, Row, Transaction, params};
use rusqlite_migration::{M, Migrations};
use serde::Serialize;
use serde_json::{Map, Value};
use tracing::Instrument as _;

use crate::apps::Manifest;
use crate::google::Identity;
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

/// A step that has shipped is never edited; a change is a new one at the end.
fn migrations() -> Migrations<'static> {
    Migrations::new(vec![M::up(SCHEMA), M::up(DELETED)])
}

const MINUTE: i64 = 60;
const DAY: i64 = 24 * 60 * MINUTE;
pub const SESSION_LIFE: i64 = 30 * DAY;
pub const LINK_LIFE: i64 = 7 * DAY;
/// Only as long as a browser takes to follow a redirect.
const CODE_LIFE: i64 = MINUTE;

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub id: String,
    pub email: String,
    pub name: String,
    pub owner: bool,
    pub disabled: bool,
}

fn account(r: &Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: r.get("id")?,
        email: r.get("email")?,
        name: r.get("name")?,
        owner: r.get("owner")?,
        disabled: r.get::<_, Option<i64>>("disabled_at")?.is_some(),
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

/// An unused invite or share link.
#[derive(Debug, PartialEq)]
pub struct Invite {
    pub id: String,
    pub name: String,
    pub expires_at: i64,
}

#[derive(Debug, PartialEq)]
pub struct Share {
    pub id: String,
    pub app: String,
    pub subject: String,
    pub subject_name: String,
    pub role: String,
    pub expires_at: i64,
}

fn share(r: &Row) -> rusqlite::Result<Share> {
    Ok(Share {
        id: r.get("id")?,
        app: r.get("app")?,
        subject: r.get("subject")?,
        subject_name: r.get("subject_name")?,
        role: r.get("role")?,
        expires_at: r.get("expires_at")?,
    })
}

/// A grant as one side of it sees it: `other` is the person on the other end.
#[derive(Debug, PartialEq)]
pub struct Grant {
    pub id: String,
    pub app: String,
    pub role: String,
    pub other: String,
}

/// Everything the account page shows.
pub struct Overview {
    /// Who can see this account's data.
    pub given: Vec<Grant>,
    /// Whose data this account can see.
    pub received: Vec<Grant>,
    pub shares: Vec<Share>,
    /// The owner's alone; empty for anyone else.
    pub accounts: Vec<Account>,
    pub invites: Vec<Invite>,
}

/// What an app is told about the person behind a session.
#[derive(Debug, PartialEq, Serialize)]
pub struct Caller {
    pub account: Person,
    /// Runs this service. For an app deciding who its existing data belongs
    /// to; it carries no right to anybody else's.
    pub owner: bool,
    pub settings: Map<String, Value>,
    /// The other accounts whose data in this app the caller may use, and how.
    pub access: Vec<Access>,
    pub expires_at: i64,
}

#[derive(Debug, PartialEq, Serialize)]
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
            let token = secret::token();
            c.execute(
                "INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)",
                params![secret::hash(&token), id, now + SESSION_LIFE],
            )?;
            Ok(SignIn::Ok(token))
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

    /// Returns the secret for the link.
    pub async fn create_invite(&self, name: String, now: i64) -> Result<String> {
        self.run("db.CreateInvite", move |c| {
            let token = secret::token();
            c.execute(
                "INSERT INTO invites (id, token_hash, name, expires_at) VALUES (?, ?, ?, ?)",
                params![secret::id(), secret::hash(&token), name, now + LINK_LIFE],
            )?;
            Ok(token)
        })
        .await
    }

    pub async fn invite(&self, token: String, now: i64) -> Result<Option<Invite>> {
        self.run("db.GetInvite", move |c| Ok(find_invite(c, &token, now)?))
            .await
    }

    pub async fn withdraw_invite(&self, id: String) -> Result<bool> {
        self.run("db.WithdrawInvite", move |c| {
            Ok(c.execute("DELETE FROM invites WHERE id = ?", [id])? > 0)
        })
        .await
    }

    /// Returns the secret for a link that offers `role` over `subject`'s data
    /// in `app`.
    pub async fn create_share(
        &self,
        subject: String,
        app: String,
        role: String,
        now: i64,
    ) -> Result<String> {
        self.run("db.CreateShare", move |c| {
            let token = secret::token();
            c.execute(
                "INSERT INTO shares (id, token_hash, app, subject, role, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    secret::id(),
                    secret::hash(&token),
                    app,
                    subject,
                    role,
                    now + LINK_LIFE
                ],
            )?;
            Ok(token)
        })
        .await
    }

    pub async fn share(&self, token: String, now: i64) -> Result<Option<Share>> {
        self.run("db.GetShare", move |c| Ok(find_share(c, &token, now)?))
            .await
    }

    /// Uses up a share link. False if it is not one `grantee` can use, which
    /// includes their own.
    pub async fn accept_share(&self, token: String, grantee: String, now: i64) -> Result<bool> {
        self.run("db.AcceptShare", move |c| {
            let Some(share) = find_share(c, &token, now)?.filter(|s| s.subject != grantee) else {
                return Ok(false);
            };
            c.execute("DELETE FROM shares WHERE id = ?", [&share.id])?;
            // One role per person per app: the newest link is what the
            // subject last meant.
            c.execute(
                "INSERT INTO grants (id, app, subject, grantee, role, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT (app, subject, grantee) DO UPDATE SET role = excluded.role",
                params![
                    secret::id(),
                    share.app,
                    share.subject,
                    grantee,
                    share.role,
                    now
                ],
            )?;
            Ok(true)
        })
        .await
    }

    pub async fn withdraw_share(&self, id: String, subject: String) -> Result<bool> {
        self.run("db.WithdrawShare", move |c| {
            Ok(c.execute(
                "DELETE FROM shares WHERE id = ? AND subject = ?",
                [id, subject],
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
            let grants = |mine: &str, other: &str| -> rusqlite::Result<Vec<Grant>> {
                c.prepare(&format!(
                    "SELECT g.id, g.app, g.role, a.name FROM grants g
                     JOIN accounts a ON a.id = g.{other}
                     WHERE g.{mine} = ? ORDER BY g.app, a.name"
                ))?
                .query_map([&account_.id], |r| {
                    Ok(Grant {
                        id: r.get(0)?,
                        app: r.get(1)?,
                        role: r.get(2)?,
                        other: r.get(3)?,
                    })
                })?
                .collect()
            };
            let mut overview = Overview {
                given: grants("subject", "grantee")?,
                received: grants("grantee", "subject")?,
                shares: c
                    .prepare(&format!(
                        "{SELECT_SHARE} WHERE s.subject = ? AND s.expires_at > ? ORDER BY s.expires_at"
                    ))?
                    .query_map(params![account_.id, now], share)?
                    .collect::<rusqlite::Result<_>>()?,
                accounts: vec![],
                invites: vec![],
            };
            if account_.owner {
                overview.accounts = c
                    .prepare("SELECT * FROM accounts ORDER BY created_at, name")?
                    .query_map([], account)?
                    .collect::<rusqlite::Result<_>>()?;
                overview.invites = c
                    .prepare("SELECT * FROM invites WHERE expires_at > ? ORDER BY expires_at")?
                    .query_map([now], invite)?
                    .collect::<rusqlite::Result<_>>()?;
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
    /// restored backup should not bring back one that was signed out.
    pub async fn backup(&self) -> Result<Vec<u8>> {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("accounts.db");
            pool.get()?
                .execute("VACUUM INTO ?", [path.to_str().context("temp path")?])
                .context("vacuum into")?;
            let copy = Connection::open(&path)?;
            copy.execute_batch("DELETE FROM codes; DELETE FROM sessions; VACUUM;")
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
    for table in ["codes", "sessions", "invites", "shares"] {
        c.execute(&format!("DELETE FROM {table} WHERE expires_at <= ?"), [now])?;
    }
    Ok(())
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
        expires_at: r.get("expires_at")?,
    })
}

fn find_invite(c: &Connection, token: &str, now: i64) -> rusqlite::Result<Option<Invite>> {
    c.query_row(
        "SELECT * FROM invites WHERE token_hash = ? AND expires_at > ?",
        params![secret::hash(token), now],
        invite,
    )
    .optional()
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
        "INSERT INTO accounts (id, email, name, created_at) VALUES (?, ?, ?, ?)",
        params![id, email, invite.name, now],
    )?;
    Ok(Some(id))
}

const SELECT_SHARE: &str =
    "SELECT s.*, a.name AS subject_name FROM shares s JOIN accounts a ON a.id = s.subject";

fn find_share(c: &Connection, token: &str, now: i64) -> rusqlite::Result<Option<Share>> {
    c.query_row(
        &format!(
            "{SELECT_SHARE} WHERE s.token_hash = ? AND s.expires_at > ? AND a.disabled_at IS NULL"
        ),
        params![secret::hash(token), now],
        share,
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
    Ok(Some(Caller {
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
