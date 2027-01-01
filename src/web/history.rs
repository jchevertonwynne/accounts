//! The history page: each entry of src/audit.rs as a sentence.

use askama::Template;
use axum::extract::{Query, State};
use serde::Deserialize;

use super::pages::{Manifests, labels};
use super::{Error, Page, User, manifests};
use crate::Server;
use crate::audit::{self, Event, Role, What, Who};
use crate::db::{Account, Offer, Person};

const PAGE: usize = 50;

#[derive(Template)]
#[template(path = "history.html")]
struct History {
    owner: bool,
    /// Whom it can be narrowed to, and whom it is, or "".
    people: Vec<Person>,
    with: String,
    lines: Vec<Line>,
    /// Where the next page starts, if there is one.
    older: Option<i64>,
}

#[derive(Debug, PartialEq)]
struct Line {
    text: String,
    /// For static/history.js to put in the reader's own time.
    datetime: String,
    at: String,
    /// The device and app it was done from, each with " · " before it.
    from: String,
}

#[derive(Deserialize)]
pub struct Filter {
    #[serde(default)]
    with: String,
    before: Option<i64>,
}

pub async fn show(State(s): State<Server>, User(user): User, Query(f): Query<Filter>) -> Page {
    let now = (s.now)();
    let manifests = manifests(&s).await?;
    let overview = s.db.overview(user.clone(), now).await?;
    let people: Vec<Person> = match user.owner {
        false => overview.people,
        true => {
            let person = |a: Account| Person {
                id: a.id,
                name: a.name,
            };
            overview.accounts.into_iter().map(person).collect()
        }
    };
    let with = Some(f.with).filter(|w| !w.is_empty());
    if with
        .as_ref()
        .is_some_and(|w| people.iter().all(|p| p.id != *w))
    {
        return Err(Error::NotFound);
    }
    let mut events =
        s.db.history(audit::Query {
            of: (!user.owner).then(|| user.id.clone()),
            with: with.clone(),
            before: f.before,
            limit: PAGE as i64 + 1,
            now,
        })
        .await?;
    let more = events.len() > PAGE;
    events.truncate(PAGE);
    Ok(super::pages::html(&History {
        owner: user.owner,
        people,
        with: with.unwrap_or_default(),
        older: events.last().filter(|_| more).map(|e| e.id),
        lines: events
            .iter()
            .map(|e| line(e, &user.id, &manifests))
            .collect(),
    }))
}

fn line(e: &Event, me: &str, manifests: &Manifests) -> Line {
    let time = jiff::Timestamp::from_second(e.at).unwrap_or_default();
    let device = match &e.what {
        What::Joined { device, .. }
        | What::RecoveryUsed { device }
        | What::SignedIn { device, .. }
        | What::Blocked { device } => Some(device.clone()),
        _ => None,
    };
    let app = e.app.as_ref().map(|app| match manifests.get(app) {
        Some(m) => m.label.clone(),
        None => app.clone(),
    });
    Line {
        text: sentence(e, me, manifests),
        datetime: time.to_string(),
        at: time.strftime("%-d %B %Y, %H:%M UTC").to_string(),
        from: device
            // What signin::device says when it cannot tell.
            .filter(|d| d != "Passkey")
            .into_iter()
            .chain(app.map(|a| format!("in {a}")))
            .map(|f| format!(" · {f}"))
            .collect(),
    }
}

/// How somebody is written of, by whether they are reading.
struct Said<'a> {
    me: bool,
    name: Option<&'a str>,
}

impl Said<'_> {
    fn subject(&self) -> String {
        match (self.me, self.name) {
            (true, _) => "You".into(),
            (_, Some(name)) => name.into(),
            _ => "A deleted account".into(),
        }
    }

    fn object(&self) -> String {
        match (self.me, self.name) {
            (true, _) => "you".into(),
            (_, Some(name)) => name.into(),
            _ => "a deleted account".into(),
        }
    }

    fn whose(&self) -> String {
        match self.me {
            true => "your".into(),
            false => format!("{}'s", self.object()),
        }
    }

    /// Of the one the sentence is about.
    fn own(&self) -> &'static str {
        if self.me { "your" } else { "their" }
    }

    fn again(&self) -> &'static str {
        if self.me { "you" } else { "them" }
    }
}

/// Nobody is "he" or "she", and no verb depends on who did it.
pub fn sentence(e: &Event, me: &str, manifests: &Manifests) -> String {
    fn said<'a>(who: &'a Who, me: &str) -> Said<'a> {
        Said {
            me: who.id == me,
            name: who.name.as_deref(),
        }
    }
    let nobody = Who {
        id: String::new(),
        name: None,
    };
    let (by, to) = (
        said(&e.actor, me),
        said(e.other.as_ref().unwrap_or(&nobody), me),
    );
    let (a, o) = (by.subject(), to.object());
    // "Coach (read only) in Weight tracker"
    let title = |app: &String, role: &String| {
        let (app, role) = labels(manifests, app, role);
        format!("{role} in {app}")
    };
    // With the two ways round of one role: theirs over the actor's data, or
    // the actor's over theirs.
    let role = |r: &Role, theirs: &str, mine: &str| {
        let title = title(&r.app, &r.role);
        match r.give {
            true => format!("{a} {} {} {title}", theirs.replace("{o}", &o), by.own()),
            false => format!("{a} {mine} {} {title}", to.whose()),
        }
    };
    let offered = |offers: &[Offer]| {
        let one = |f: &Offer| match f.give {
            true => format!("to be {} {}", by.own(), title(&f.app, &f.role)),
            false => format!("to have {} as {}", by.again(), title(&f.app, &f.role)),
        };
        let all: Vec<_> = offers.iter().map(one).collect();
        match all.is_empty() {
            true => String::new(),
            false => format!(", {}", all.join(" and ")),
        }
    };
    let named = |name: &Option<String>| name.clone().unwrap_or("somebody".into());
    match &e.what {
        What::Invited {
            name,
            offers,
            limit,
        } => {
            let more = match limit {
                0 => String::new(),
                1 => ", and let them invite 1 person".into(),
                n => format!(", and let them invite {n} people"),
            };
            format!("{a} invited {}{}{more}", named(name), offered(offers))
        }
        What::InviteWithdrawn { name } => format!("{a} withdrew the invite for {}", named(name)),
        What::Joined { passkey, .. } => {
            format!("{a} joined with {}, invited by {o}", means(*passkey))
        }
        What::LinkMade { offers } => {
            format!("{a} made a link to connect with someone{}", offered(offers))
        }
        What::LinkWithdrawn => format!("{a} withdrew a link to connect"),
        What::Connected => format!("{a} connected with {o}"),
        What::Disconnected => format!("{a} disconnected from {o}"),
        What::Left => {
            format!("An account connected with {o} was deleted, which ended anything they shared")
        }
        What::Asked(r) => role(r, "asked {o} to be", "asked to be"),
        What::Agreed(r) => role(r, "agreed to {o} being", "agreed to be"),
        What::Refused(r) => role(r, "said no to {o} being", "said no to being"),
        What::Withdrew(r) => role(r, "stopped asking {o} to be", "stopped asking to be"),
        What::Ended(r) => role(r, "stopped {o} being", "stopped being"),
        What::Renamed { name: Some(name) } => {
            format!("{a} changed {} name from {name}", by.own())
        }
        What::Renamed { name: None } => format!("{a} changed {} name", by.own()),
        What::Disabled => format!("{a} disabled {} account", to.whose()),
        What::Enabled => format!("{a} enabled {} account", to.whose()),
        What::Deleted if e.other.as_ref() == Some(&e.actor) => {
            "Somebody deleted their own account".into()
        }
        What::Deleted => format!("{a} deleted an account"),
        What::InviteLimit { limit: 0 } => format!("{a} stopped {o} inviting people"),
        What::InviteLimit { limit: 1 } => format!("{a} let {o} invite 1 person in all"),
        What::InviteLimit { limit } => format!("{a} let {o} invite {limit} people in all"),
        What::PasskeyAdded { device } => format!("{a} added a passkey{}", made(device)),
        What::PasskeyRemoved { device } => format!("{a} removed a passkey{}", made(device)),
        What::RecoveryMade => format!("{a} made a new sign-in link for {o}"),
        What::RecoveryUsed { .. } => {
            format!("{a} used a new sign-in link, and made a passkey with it")
        }
        What::SignedIn { passkey, .. } => format!("{a} signed in with {}", means(*passkey)),
        What::SignedOutEverywhere => format!("{a} signed out everywhere"),
        What::Blocked { .. } => format!("{a} tried to sign in while disabled"),
    }
}

fn means(passkey: bool) -> &'static str {
    if passkey { "a passkey" } else { "Google" }
}

fn made(device: &str) -> String {
    match device {
        "Passkey" => String::new(),
        device => format!(" ({device})"),
    }
}
