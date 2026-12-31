//! The pages, each a template in templates/.

use std::collections::BTreeMap;

use askama::Template;
use axum::response::Html;

use crate::Server;
use crate::apps::Manifest;
use crate::db::{Account, Grant, Overview};

macro_rules! page {
    ($($name:ident)*) => {$(
        impl $name {
            pub fn page(&self) -> Html<String> {
                Html(self.render().expect("rendering into a string cannot fail"))
            }
        }
    )*};
}
page!(Delete Welcome Message Invited NewLink Offered DevLogin Home);

#[derive(Template)]
#[template(path = "welcome.html")]
pub struct Welcome {}

#[derive(Template)]
#[template(path = "message.html")]
pub struct Message {
    pub title: &'static str,
    pub text: &'static str,
}

#[derive(Template)]
#[template(path = "invited.html")]
pub struct Invited {
    pub name: String,
    pub token: String,
}

#[derive(Template)]
#[template(path = "new_link.html")]
pub struct NewLink {
    pub title: &'static str,
    pub text: String,
    pub link: String,
}

#[derive(Template)]
#[template(path = "offered.html")]
pub struct Offered {
    pub from: String,
    pub app: String,
    pub role: String,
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

/// A role someone can offer, and the form value that names it.
pub struct Choice {
    value: String,
    label: String,
}

/// A line with a button that undoes it.
pub struct Item {
    id: String,
    title: String,
    detail: String,
}

#[derive(Template)]
#[template(path = "home.html")]
pub struct Home {
    user: Account,
    apps: Vec<AppLink>,
    choices: Vec<Choice>,
    given: Vec<Item>,
    received: Vec<Item>,
    shares: Vec<Item>,
    accounts: Vec<Account>,
    invites: Vec<Item>,
}

fn until(expires_at: i64) -> String {
    jiff::Timestamp::from_second(expires_at)
        .map(|t| format!("unused, expires {}", t.strftime("%-d %B")))
        .unwrap_or_default()
}

impl Home {
    pub fn new(
        s: &Server,
        user: Account,
        o: Overview,
        manifests: &BTreeMap<String, Manifest>,
    ) -> Home {
        // An app or role that has since gone is still listed, by its bare
        // name, so that it can still be revoked.
        let describe = |app: &str, role: &str| {
            let manifest = manifests.get(app);
            let app = manifest.map_or(app, |m| &m.label);
            let role = manifest
                .and_then(|m| m.roles.get(role))
                .map_or(role, |r| &r.label);
            format!("{app}: {role}")
        };
        let grants = |grants: Vec<Grant>| {
            grants
                .into_iter()
                .map(|g| Item {
                    detail: describe(&g.app, &g.role),
                    id: g.id,
                    title: g.other,
                })
                .collect()
        };
        Home {
            apps: s
                .apps
                .iter()
                .map(|(name, app)| AppLink {
                    label: manifests.get(name).map_or(name, |m| &m.label).to_string(),
                    url: app.url.to_string(),
                })
                .collect(),
            choices: manifests
                .iter()
                .flat_map(|(app, m)| {
                    m.roles.iter().map(move |(role, r)| Choice {
                        value: format!("{app}/{role}"),
                        label: format!("{}: {}", m.label, r.label),
                    })
                })
                .collect(),
            given: grants(o.given),
            received: grants(o.received),
            shares: o
                .shares
                .into_iter()
                .map(|sh| Item {
                    title: describe(&sh.app, &sh.role),
                    id: sh.id,
                    detail: until(sh.expires_at),
                })
                .collect(),
            accounts: o.accounts,
            invites: o
                .invites
                .into_iter()
                .map(|i| Item {
                    id: i.id,
                    title: i.name,
                    detail: until(i.expires_at),
                })
                .collect(),
            user,
        }
    }
}
