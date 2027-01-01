//! The pages, each a template in templates/.

use std::collections::BTreeMap;

use askama::Template;
use axum::response::Html;

use crate::Server;
use crate::apps::Manifest;
use crate::db::{Account, Device, Grant, Offer, Overview, Waiting, Wanted, Ways};
use crate::notify;
use crate::passkey::{ALGORITHMS, For};
use crate::secret;

pub fn html(page: &impl Template) -> Html<String> {
    Html(page.render().expect("rendering into a string cannot fail"))
}

macro_rules! page {
    ($($name:ident)*) => {$(
        impl $name {
            pub fn page(&self) -> Html<String> {
                html(self)
            }
        }
    )*};
}
page!(Delete Welcome Message Invited NewLink MakeLink Agree Connect Recover Person DevLogin Home);

#[derive(Template)]
#[template(path = "welcome.html")]
pub struct Welcome {
    pub passkey: UsePasskey,
}

/// The button that signs in with a passkey.
pub struct UsePasskey {
    challenge: String,
    rp_id: String,
    /// Where to, once they have.
    next: String,
}

impl UsePasskey {
    pub fn new(s: &Server, next: String) -> UsePasskey {
        UsePasskey {
            challenge: s.passkeys.challenge(For::SignIn, (s.now)()),
            rp_id: s.passkeys.rp_id.clone(),
            next,
        }
    }
}

/// The button that makes one.
pub struct MakePasskey {
    action: &'static str,
    /// The secret of the link that lets someone who is not signed in.
    ticket: String,
    challenge: String,
    rp_id: String,
    /// An authenticator keeps one passkey for each of these, and shows `user`.
    /// It is not used here: a passkey is looked up by its own id.
    handle: String,
    user: String,
    /// Passkeys not to make another beside, separated by commas.
    exclude: String,
    algorithms: String,
}

impl MakePasskey {
    pub fn new(s: &Server, what: For, user: &str, ways: Option<&Ways>) -> MakePasskey {
        let (action, ticket) = match what {
            For::Invite(token) => ("/passkeys/join", token),
            For::Recovery(token) => ("/passkeys/recover", token),
            For::Account(_) | For::SignIn => ("/passkeys", ""),
        };
        let keys = ways.into_iter().flat_map(|w| &w.passkeys);
        MakePasskey {
            action,
            ticket: ticket.to_string(),
            challenge: s.passkeys.challenge(what, (s.now)()),
            rp_id: s.passkeys.rp_id.clone(),
            handle: secret::token(),
            user: user.to_string(),
            exclude: keys
                .map(|k| k.credential.clone())
                .collect::<Vec<_>>()
                .join(","),
            algorithms: ALGORITHMS.map(|a| a.to_string()).join(","),
        }
    }
}

#[derive(Template)]
#[template(path = "recover.html")]
pub struct Recover {
    pub name: String,
    pub passkey: MakePasskey,
}

#[derive(Template)]
#[template(path = "message.html")]
pub struct Message {
    pub title: &'static str,
    pub text: &'static str,
}

#[derive(Template)]
#[template(path = "invited.html")]
pub struct Invited {
    pub from: String,
    pub name: String,
    pub asks: Vec<Ask>,
    pub token: String,
    pub passkey: MakePasskey,
}

#[derive(Template)]
#[template(path = "new_link.html")]
pub struct NewLink {
    pub title: &'static str,
    pub text: String,
    pub link: String,
    /// To send it with, where the browser can share.
    pub message: String,
    /// How long it works for.
    pub life: &'static str,
    /// Where to make the next one.
    pub another: Option<&'static str>,
}

#[derive(Template)]
#[template(path = "connect.html")]
pub struct Connect {
    pub asks: Vec<Ask>,
    pub from: String,
    pub token: String,
}

#[derive(Template)]
#[template(path = "delete.html")]
pub struct Delete {
    pub account: Account,
    pub own: bool,
    pub apps: Vec<String>,
}

#[derive(Template)]
#[template(path = "dev_login.html")]
pub struct DevLogin {
    pub next: String,
    pub invite: String,
}

pub struct AppLink {
    label: String,
    url: String,
}

/// A line with a button that undoes it.
pub struct Item {
    id: String,
    title: String,
    detail: String,
}

/// Someone the user is connected with, and in a line each, what they share.
pub struct Contact {
    id: String,
    name: String,
    lines: Vec<String>,
}

pub type Manifests = BTreeMap<String, Manifest>;

/// "Weight tracker" and "Coach (read only)". An app or role that has since gone
/// is still named, by its bare name, so that it can still be ended.
pub fn labels(manifests: &Manifests, app: &String, role: &String) -> (String, String) {
    let manifest = manifests.get(app);
    let role = manifest
        .and_then(|m| m.roles.get(role))
        .map_or(role, |r| &r.label);
    let app = manifest.map_or(app, |m| &m.label);
    (app.clone(), role.clone())
}

/// A role someone would like, to whoever is being asked.
pub struct Ask {
    pub id: String,
    pub app: String,
    pub text: String,
}

fn ask(id: String, from: &str, offer: &Offer, manifests: &Manifests) -> Ask {
    let (app, role) = labels(manifests, &offer.app, &offer.role);
    Ask {
        id,
        app,
        text: match offer.give {
            true => format!("You'd be {from}'s {role}"),
            false => format!("{from} would be your {role}"),
        },
    }
}

/// What a link will ask for, to someone deciding whether to use it.
pub fn asks(from: &str, offers: &[Offer], manifests: &Manifests) -> Vec<Ask> {
    offers
        .iter()
        .map(|o| ask(String::new(), from, o, manifests))
        .collect()
}

#[derive(Template)]
#[template(path = "agree.html")]
pub struct Agree {
    asks: Vec<Ask>,
}

impl Agree {
    pub fn new(waiting: Vec<Waiting>, manifests: &Manifests) -> Agree {
        Agree {
            asks: waiting
                .into_iter()
                .map(|w| ask(w.id, &w.from.name, &w.offer, manifests))
                .collect(),
        }
    }
}

/// The most one person can be let to invite.
pub const MAX_INVITES: i64 = 500;

#[derive(Clone, Copy, PartialEq)]
pub enum Making {
    /// For someone who has an account.
    Link,
    /// For someone who does not, by the owner or somebody they let invite.
    Invite { owner: bool },
}

pub struct Choice {
    app: String,
    label: String,
    /// Name and label.
    roles: Vec<(String, String)>,
    /// The roles chosen the last time, or "".
    me: String,
    them: String,
}

#[derive(Template)]
#[template(path = "make_link.html")]
pub struct MakeLink {
    /// For a new account, rather than to someone who has one.
    invite: bool,
    owner: bool,
    choices: Vec<Choice>,
}

impl MakeLink {
    /// Starts from what the `last` one asked for: a coach brings in one client
    /// after another.
    pub fn new(making: Making, last: &[Offer], manifests: &Manifests) -> MakeLink {
        let chosen = |app: &str, give: bool| {
            let mut of = last.iter().filter(|o| o.app == app && o.give == give);
            of.next().map(|o| o.role.clone()).unwrap_or_default()
        };
        let choice = |(app, m): (&String, &Manifest)| Choice {
            me: chosen(app, false),
            them: chosen(app, true),
            app: app.clone(),
            label: m.label.clone(),
            roles: m
                .roles
                .iter()
                .map(|(name, r)| (name.clone(), r.label.clone()))
                .collect(),
        };
        MakeLink {
            invite: making != Making::Link,
            owner: making == Making::Invite { owner: true },
            choices: manifests
                .iter()
                .filter(|(_, m)| !m.roles.is_empty())
                .map(choice)
                .collect(),
        }
    }
}

#[derive(Template)]
#[template(path = "home.html")]
pub struct Home {
    user: Account,
    apps: Vec<AppLink>,
    people: Vec<Contact>,
    links: Vec<Item>,
    accounts: Vec<Group>,
    invites: Vec<Item>,
    /// How many more they can send. None for the owner, who has no limit.
    left: Option<i64>,
    google: bool,
    keys: Vec<Item>,
    /// Whether they would still have a way in without one of `keys`.
    removable: bool,
    passkey: MakePasskey,
    notices: Notices,
}

/// What somebody is told about, and where.
pub struct Notices {
    devices: Vec<Item>,
    /// By which push.js knows this browser among them: id and mark.
    marks: Vec<(String, String)>,
    choices: Vec<Notice>,
    /// What a browser subscribes against.
    key: String,
}

pub struct Notice {
    /// The app and kind, as the form sends them back.
    id: String,
    /// The app's label, or "" for this site.
    app: String,
    label: String,
    on: bool,
}

impl Notices {
    pub fn new(
        user: &Account,
        o: &Overview,
        (devices, wanted): (Vec<Device>, Vec<Wanted>),
        manifests: &Manifests,
        key: &str,
    ) -> Notices {
        let notice = |app: &str, kind: &str, name: &str, label: &str, unless: bool| Notice {
            on: wanted
                .iter()
                .find(|w| w.app == app && w.kind == kind)
                .map_or(unless, |w| w.wanted),
            id: format!("{app}/{kind}"),
            app: name.into(),
            label: label.into(),
        };
        let own = notify::OWN.iter();
        let mut choices: Vec<Notice> = own
            .map(|(kind, label)| notice(notify::SITE, kind, "", label, true))
            .collect();
        for (app, m) in manifests {
            // Nobody is offered news of clients without having any.
            let has = |permission: &String| {
                o.grants.iter().any(|g| {
                    let role = m.roles.get(&g.role);
                    g.app == *app
                        && g.grantee == user.id
                        && role.is_some_and(|r| r.can.contains(permission))
                })
            };
            let theirs = m
                .notices
                .iter()
                .filter(|(_, n)| n.needs.as_ref().is_none_or(has));
            choices.extend(theirs.map(|(kind, n)| notice(app, kind, &m.label, &n.label, false)));
        }
        Notices {
            marks: devices
                .iter()
                .map(|d| (d.id.clone(), d.mark.clone()))
                .collect(),
            devices: devices
                .into_iter()
                .map(|d| Item {
                    id: d.id,
                    title: d.name,
                    detail: format!("since {}", day(d.created_at)),
                })
                .collect(),
            choices,
            key: key.into(),
        }
    }
}

/// An account in the owner's list, with a line about it.
pub struct Member {
    account: Account,
    about: String,
}

/// Someone the owner invited, and everyone who is here through them: those they
/// invited, and those that these did.
pub struct Group {
    head: Member,
    invited: Vec<Member>,
}

fn groups(o: &Overview) -> Vec<Group> {
    // Who invited `a`, unless it was the owner or they are gone.
    fn by<'a>(o: &'a Overview, a: &Account) -> Option<&'a Account> {
        let id = a.invited_by.as_ref()?;
        o.accounts.iter().find(|b| b.id == *id && !b.owner)
    }
    fn head<'a>(o: &'a Overview, a: &'a Account) -> &'a Account {
        by(o, a).map_or(a, |b| head(o, b))
    }
    let member = |a: &Account, top: &Account| {
        let mut about = vec![match a.email.is_empty() {
            true => "signs in with a passkey".into(),
            false => a.email.clone(),
        }];
        about.extend(a.owner.then(|| "owner".into()));
        about.extend(a.disabled.then(|| "disabled".into()));
        let used = o.invited.get(&a.id).copied().unwrap_or(0);
        about.extend(
            (a.invite_limit > 0).then(|| format!("{used} of {} invites used", a.invite_limit)),
        );
        // Being listed under them says it already.
        let through = by(o, a).filter(|b| b.id != top.id);
        about.extend(through.map(|b| format!("invited by {}", b.name)));
        Member {
            account: a.clone(),
            about: about.join(", "),
        }
    };
    let mut groups: Vec<(&Account, Vec<Member>)> = Vec::new();
    for a in o.accounts.iter().filter(|a| by(o, a).is_none()) {
        groups.push((a, vec![]));
    }
    for a in &o.accounts {
        let top = head(o, a);
        let group = groups.iter_mut().find(|(g, _)| g.id == top.id);
        if let Some((_, invited)) = group.filter(|_| a.id != top.id) {
            invited.push(member(a, top));
        }
    }
    groups
        .into_iter()
        .map(|(top, invited)| Group {
            head: member(top, top),
            invited,
        })
        .collect()
}

fn until(expires_at: i64) -> String {
    jiff::Timestamp::from_second(expires_at)
        .map(|t| format!("unused, expires {}", t.strftime("%-d %B")))
        .unwrap_or_default()
}

fn day(at: i64) -> String {
    jiff::Timestamp::from_second(at)
        .map(|t| t.strftime("%-d %B %Y").to_string())
        .unwrap_or_default()
}

impl Home {
    pub fn new(
        s: &Server,
        user: Account,
        o: Overview,
        ways: Ways,
        notices: Notices,
        manifests: &Manifests,
    ) -> Home {
        let people = o
            .people
            .iter()
            .map(|p| Contact {
                id: p.id.clone(),
                name: p.name.clone(),
                lines: o
                    .grants
                    .iter()
                    .filter_map(|g| {
                        let (app, role) = labels(manifests, &g.app, &g.role);
                        if g.grantee == p.id {
                            Some(format!("{app}: your {role}"))
                        } else if g.subject == p.id {
                            Some(format!("{app}: you're their {role}"))
                        } else {
                            None
                        }
                    })
                    .chain(o.asked.iter().filter_map(|g| {
                        let (app, role) = labels(manifests, &g.app, &g.role);
                        if g.grantee == p.id {
                            Some(format!("{app}: hasn't said yes to being your {role}"))
                        } else if g.subject == p.id {
                            Some(format!("{app}: hasn't said yes to you as their {role}"))
                        } else {
                            None
                        }
                    }))
                    .collect(),
            })
            .collect();
        let accounts = groups(&o);
        // What their phone lists the passkey under.
        let label = match user.email.is_empty() {
            true => &user.name,
            false => &user.email,
        };
        Home {
            notices,
            passkey: MakePasskey::new(s, For::Account(&user.id), label, Some(&ways)),
            google: ways.google,
            removable: ways.google || ways.passkeys.len() > 1,
            keys: ways
                .passkeys
                .into_iter()
                .map(|k| Item {
                    id: k.credential,
                    title: k.name,
                    detail: {
                        let (made, used) = (day(k.created_at), day(k.used_at));
                        match &*k.made_on {
                            // What signin::device says when it cannot tell.
                            "Passkey" => format!("made {made}, last used {used}"),
                            on => format!("made on {on}, {made}, last used {used}"),
                        }
                    },
                })
                .collect(),
            apps: s
                .apps
                .iter()
                .map(|(name, app)| AppLink {
                    label: manifests.get(name).map_or(name, |m| &m.label).to_string(),
                    url: app.url.to_string(),
                })
                .collect(),
            people,
            links: o
                .links
                .into_iter()
                .map(|l| Item {
                    id: l.id,
                    title: "Link to connect".into(),
                    detail: until(l.expires_at),
                })
                .collect(),
            accounts,
            left: (!user.owner).then(|| {
                let used = o.invited.get(&user.id).copied().unwrap_or(0);
                (user.invite_limit - used).max(0)
            }),
            invites: o
                .invites
                .into_iter()
                .map(|i| Item {
                    id: i.id,
                    title: i.name,
                    detail: match i.by.id == user.id {
                        true => until(i.expires_at),
                        false => format!("from {}, {}", i.by.name, until(i.expires_at)),
                    },
                })
                .collect(),
            user,
        }
    }
}

#[derive(Template)]
#[template(path = "person.html")]
pub struct Person {
    id: String,
    name: String,
    /// What they can do with the user's data, and the other way round.
    given: Vec<Item>,
    received: Vec<Item>,
}

impl Person {
    /// None if the user is not connected with `id`.
    pub fn new(id: &str, o: Overview, manifests: &Manifests) -> Option<Person> {
        let person = o.people.into_iter().find(|p| p.id == id)?;
        let item = |g: &Grant| {
            let (title, detail) = labels(manifests, &g.app, &g.role);
            Item {
                id: g.id.clone(),
                title,
                detail,
            }
        };
        let grants = |keep: fn(&Grant) -> &String| {
            let theirs = |g: &&Grant| keep(g) == id;
            o.grants.iter().filter(theirs).map(item).collect::<Vec<_>>()
        };
        Some(Person {
            given: grants(|g| &g.grantee),
            received: grants(|g| &g.subject),
            id: person.id,
            name: person.name,
        })
    }
}
