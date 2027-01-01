//! The history: who let whom in, and who let whom see what. Every entry is
//! written in the transaction that made the change, so neither happens without
//! the other, and nothing here or on any page changes one afterwards.
//!
//! An entry holds ids, not names, so it reads with the name somebody has now and
//! with none once they are deleted. The two places a name has to be written
//! down, an invite's and one somebody changed from, are blanked by [`forget`].

use anyhow::Result;
use r2d2_sqlite::rusqlite;
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use serde::{Deserialize, Serialize};

use crate::db::{Grant, Offer};

/// Signing in is most of what happens, and the least worth keeping.
const KEPT: i64 = 365 * 24 * 60 * 60;
const SIGN_INS_KEPT: i64 = 90 * 24 * 60 * 60;

/// A role over somebody's data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Role {
    pub app: String,
    pub role: String,
    /// Whether the data is that of whoever did this; if not, the other's.
    pub give: bool,
}

impl Role {
    pub fn new(g: &Grant, actor: &str) -> Role {
        Role {
            app: g.app.clone(),
            role: g.role.clone(),
            give: g.subject == actor,
        }
    }
}

/// What happened. Stored as JSON: a field can be added if it has a default, and
/// a name that has been used is never given to something else.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    Invited {
        name: Option<String>,
        offers: Vec<Offer>,
        limit: i64,
    },
    InviteWithdrawn {
        name: Option<String>,
    },
    /// The other is whoever invited them.
    Joined {
        passkey: bool,
        device: String,
    },
    LinkMade {
        offers: Vec<Offer>,
    },
    LinkWithdrawn,
    Connected,
    Disconnected,
    /// Somebody the other was connected with is no more.
    Left,
    Asked(Role),
    Agreed(Role),
    Refused(Role),
    /// Asked, and then thought better of it.
    Withdrew(Role),
    Ended(Role),
    Renamed {
        /// From.
        name: Option<String>,
    },
    Disabled,
    Enabled,
    Deleted,
    InviteLimit {
        limit: i64,
    },
    PasskeyAdded {
        device: String,
    },
    PasskeyRemoved {
        device: String,
    },
    RecoveryMade,
    RecoveryUsed {
        device: String,
    },
    SignedIn {
        passkey: bool,
        device: String,
    },
    SignedOutEverywhere,
    /// Tried to sign in to a disabled account.
    Blocked {
        device: String,
    },
}

/// Who did something, when, and from where.
#[derive(Clone, Debug)]
pub struct By {
    pub account: String,
    /// The app they did it in; None for this site.
    pub app: Option<String>,
    pub at: i64,
}

impl By {
    pub fn here(account: &str, at: i64) -> By {
        By {
            account: account.into(),
            app: None,
            at,
        }
    }

    pub fn within(app: &str, account: &str, at: i64) -> By {
        By {
            app: Some(app.into()),
            ..By::here(account, at)
        }
    }

    /// Writes down that they did `what`, to or with `other`.
    pub fn did(&self, c: &Connection, what: What, other: Option<&str>) -> Result<()> {
        self.write(c, what, other, None)
    }

    /// The same of an invite, which everything about it is found by.
    pub fn did_invite(
        &self,
        c: &Connection,
        what: What,
        other: Option<&str>,
        invite: &str,
    ) -> Result<()> {
        self.write(c, what, other, Some(invite))
    }

    fn write(
        &self,
        c: &Connection,
        what: What,
        other: Option<&str>,
        invite: Option<&str>,
    ) -> Result<()> {
        let kept = match what {
            What::SignedIn { .. } | What::SignedOutEverywhere | What::Blocked { .. } => {
                SIGN_INS_KEPT
            }
            _ => KEPT,
        };
        c.execute(
            "INSERT INTO events (at, expires_at, actor, other, app, invite, what)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                self.at,
                self.at + kept,
                self.account,
                other,
                self.app,
                invite,
                serde_json::to_string(&what)?
            ],
        )?;
        Ok(())
    }

    /// Once an hour at most, since trying again is all they can do.
    pub fn was_blocked(&self, c: &Connection, device: &str) -> Result<()> {
        let lately: Option<i64> = c
            .query_row(
                "SELECT id FROM events WHERE actor = ? AND at > ? AND what ->> 'kind' = 'blocked'",
                params![self.account, self.at - 60 * 60],
                |r| r.get(0),
            )
            .optional()?;
        match lately {
            Some(_) => Ok(()),
            None => self.did(
                c,
                What::Blocked {
                    device: device.into(),
                },
                None,
            ),
        }
    }
}

/// Blanks the names written down by, or of, an account being deleted.
pub fn forget(c: &Connection, account: &str) -> rusqlite::Result<()> {
    c.execute(
        "UPDATE events SET what = json_set(what, '$.name', NULL)
         WHERE what ->> 'name' IS NOT NULL AND (actor = ?1 OR invite IN (
             SELECT invite FROM events WHERE actor = ?1 AND what ->> 'kind' = 'joined'))",
        [account],
    )?;
    Ok(())
}

/// Somebody in an entry, with their name unless they have been deleted.
#[derive(Clone, Debug, PartialEq)]
pub struct Who {
    pub id: String,
    pub name: Option<String>,
}

#[derive(Debug, PartialEq)]
pub struct Event {
    pub id: i64,
    pub at: i64,
    pub actor: Who,
    pub other: Option<Who>,
    pub app: Option<String>,
    pub what: What,
}

fn event(r: &Row) -> rusqlite::Result<Event> {
    let what: String = r.get("what")?;
    let mut what = serde_json::from_str(&what).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    // Whoever took up an invite may not go by what its sender called them.
    if let What::Invited { name, .. } = &mut what {
        let now: Option<String> = r.get("joined_name")?;
        *name = now.or(name.take());
    }
    let other: Option<String> = r.get("other")?;
    let other_name = r.get("other_name")?;
    Ok(Event {
        id: r.get("id")?,
        at: r.get("at")?,
        actor: Who {
            id: r.get("actor")?,
            name: r.get("actor_name")?,
        },
        other: other.map(|id| Who {
            id,
            name: other_name,
        }),
        app: r.get("app")?,
        what,
    })
}

/// Which entries to show.
pub struct Query {
    /// Only what this account did or had done to it; None for everything.
    pub of: Option<String>,
    /// Of those, only what has to do with this one too.
    pub with: Option<String>,
    /// Older than this entry.
    pub before: Option<i64>,
    pub limit: i64,
    pub now: i64,
}

const SELECT: &str = "SELECT e.*, a.name AS actor_name, o.name AS other_name,
        (SELECT x.name FROM events j JOIN accounts x ON x.id = j.actor
         WHERE j.invite = e.invite AND j.what ->> 'kind' = 'joined') AS joined_name
     FROM events e
     LEFT JOIN accounts a ON a.id = e.actor
     LEFT JOIN accounts o ON o.id = e.other";

/// Every entry since `id`, oldest first.
pub fn after(c: &Connection, id: i64) -> rusqlite::Result<Vec<Event>> {
    c.prepare(&format!("{SELECT} WHERE e.id > ? ORDER BY e.id"))?
        .query_map([id], event)?
        .collect()
}

/// Newest first.
pub fn list(c: &Connection, q: &Query) -> rusqlite::Result<Vec<Event>> {
    c.prepare(&format!(
        "{SELECT}
         WHERE e.expires_at > ?1
           AND (?2 IS NULL OR e.actor = ?2 OR e.other = ?2)
           AND (?3 IS NULL OR e.actor = ?3 OR e.other = ?3)
           AND (?4 IS NULL OR e.id < ?4)
         ORDER BY e.id DESC LIMIT ?5"
    ))?
    .query_map(params![q.now, q.of, q.with, q.before, q.limit], event)?
    .collect()
}
