//! Notifications to people's phones, for this site and for the apps.
//!
//! A phone is turned on once, here, and works for every app: an app says that
//! something happened to somebody's data, and this finds whom to tell, whether
//! they want to know, and on what. So an app holds no phone, and never learns
//! who was told.
//!
//! What happens on this site is told from the history, in the words it has
//! there. Nothing is sent twice, and nothing late: what was missed while this
//! was down stays in the history alone.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result};
use homelab::push::{Delivery, Sender, Sent, Subscription};
use serde_json::json;

use crate::Server;
use crate::audit::{Event, What};
use crate::db::Target;
use crate::web;

const LOOK_EVERY: Duration = Duration::from_secs(5);
/// A phone that is off for longer can read the history instead.
const TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// What this site tells people about, on unless they turn it off. Under the
/// app "", which no app can be called.
pub const SITE: &str = "";
pub const SHARING: &str = "sharing";
pub const SECURITY: &str = "security";
pub const OWN: [(&str, &str); 2] = [
    (
        SHARING,
        "Someone joins, connects, asks to share or says yes",
    ),
    (
        SECURITY,
        "A passkey or sign-in link is made for your account",
    ),
];

pub struct Message {
    pub title: String,
    pub body: String,
    /// Where tapping it goes.
    pub url: String,
    pub urgent: bool,
}

/// The key every phone subscribed against, made the first time. Beside the
/// database and not in it, so that it is not in the backups: with the phones,
/// which are left out of them too, it is what it takes to notify people.
pub fn key(path: &Path) -> Result<String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    match std::fs::read_to_string(path) {
        Ok(key) => return Ok(key.trim().to_string()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("open {}", path.display())),
    }
    let key = Sender::new_key();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(key.as_bytes())?;
    file.sync_all()?;
    Ok(key)
}

/// Sends in the background, and forgets any phone that is no longer there.
pub fn send(s: &Server, to: Vec<Target>, message: &Message) {
    let payload = json!({ "title": message.title, "body": message.body, "url": message.url });
    let payload = payload.to_string();
    let how = Delivery {
        ttl: TTL,
        urgent: message.urgent,
    };
    for target in to {
        let (s, payload) = (s.clone(), payload.clone());
        tokio::spawn(async move {
            let sent = s.push.send(&target.subscription, &payload, how).await;
            if sent == Sent::Gone {
                let gone = s.db.drop_device(target.subscription.endpoint).await;
                if let Err(err) = gone {
                    tracing::error!(error = format!("{err:#}"), "forgetting a phone");
                }
            }
        });
    }
}

/// Whom an entry of the history is news to, and of which kind.
fn news(e: &Event) -> Option<(&str, &'static str)> {
    let other = e.other.as_ref().map(|o| o.id.as_str());
    match &e.what {
        What::Joined { .. } | What::Connected | What::Asked(_) | What::Agreed(_) => {
            Some((other?, SHARING))
        }
        What::RecoveryMade => Some((other?, SECURITY)),
        What::PasskeyAdded { .. } | What::RecoveryUsed { .. } => Some((&e.actor.id, SECURITY)),
        _ => None,
    }
}

/// What sends, and in tests only writes down what it would have.
#[derive(Clone)]
pub struct Push {
    sender: Sender,
    #[cfg(test)]
    pub sent: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

impl Push {
    pub fn new(key: &str, contact: &str) -> Result<Push> {
        Ok(Push {
            sender: Sender::new(key, contact)?,
            #[cfg(test)]
            sent: Default::default(),
        })
    }

    pub fn public_key(&self) -> &str {
        self.sender.public_key()
    }

    #[cfg(not(test))]
    async fn send(&self, to: &Subscription, payload: &str, how: Delivery) -> Sent {
        self.sender.send(to, payload.as_bytes(), how).await
    }

    #[cfg(test)]
    async fn send(&self, to: &Subscription, payload: &str, _: Delivery) -> Sent {
        let sent = (to.endpoint.clone(), payload.to_string());
        self.sent.lock().unwrap().push(sent);
        match to.endpoint.ends_with("gone") {
            true => Sent::Gone,
            false => Sent::Yes,
        }
    }
}

/// Tells people what has happened on this site since `after`. The last entry
/// it looked at.
pub async fn tell(s: &Server, after: i64) -> Result<i64> {
    let events = s.db.events_after(after).await?;
    let Some(last) = events.last().map(|e| e.id) else {
        return Ok(after);
    };
    let manifests = web::manifests(s).await?;
    for e in &events {
        let Some((to, kind)) = news(e) else { continue };
        // Using a link asks for things and shows them at once, to be agreed to
        // there: only what was left is news.
        if let What::Asked(role) = &e.what
            && !s.db.is_waiting(&e.actor.id, to, role.clone()).await?
        {
            continue;
        }
        let targets =
            s.db.devices_for(to.into(), SITE.into(), kind.into(), true)
                .await?;
        if targets.is_empty() {
            continue;
        }
        let app = match &e.what {
            What::Asked(r) | What::Agreed(r) => s.apps.get(&r.app),
            _ => None,
        };
        let message = Message {
            title: web::sentence(e, to, &manifests),
            body: match kind {
                SECURITY => "If that wasn't you or someone you asked, tap to check.".into(),
                _ => String::new(),
            },
            url: match app {
                Some(app) => app.url.to_string(),
                None => s
                    .public_url
                    .join("/history")
                    .map_or_else(|_| "/".into(), String::from),
            },
            urgent: kind == SECURITY,
        };
        send(s, targets, &message);
    }
    Ok(last)
}

/// Runs [`tell`] for the life of the process.
pub fn spawn(s: Server) {
    tokio::spawn(async move {
        let mut after = None;
        loop {
            let done = async {
                match after {
                    Some(id) => tell(&s, id).await,
                    None => s.db.last_event().await,
                }
            };
            match done.await {
                Ok(id) => after = Some(id),
                Err(err) => tracing::error!(error = format!("{err:#}"), "telling people"),
            }
            tokio::time::sleep(LOOK_EVERY).await;
        }
    });
}
