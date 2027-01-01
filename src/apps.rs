//! The apps that sign people in here, and what each has declared about itself.
//!
//! The two halves come from different places on purpose. [`Registry`] is
//! deployment configuration: which apps exist, where a sign-in may send
//! someone back to, and what each app authenticates with. [`Manifest`] is the
//! app's own, sent by the app when it starts: the roles its users can give
//! each other and the settings it keeps on an account. This service gives
//! neither any meaning. It stores that Sam gave Alex "coach" and reports the
//! permissions that carries; the app decides what a permission allows.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq as _;
use url::Url;

use crate::secret;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    /// Where the account page links to.
    pub url: Url,
    /// The only places a sign-in for this app may return to, matched exactly.
    pub redirect_uris: BTreeSet<String>,
    /// The SHA-256 of the token the app presents on the internal API, so this
    /// file is not itself a secret. The token must be random
    /// (`openssl rand -hex 32`), not a password.
    pub token_sha256: String,
}

#[derive(Clone, Debug, Default)]
pub struct Registry(BTreeMap<String, App>);

impl Registry {
    pub fn parse(raw: &str) -> Result<Registry> {
        let apps: BTreeMap<String, App> = serde_json::from_str(raw).context("parse")?;
        let mut tokens = BTreeSet::new();
        for (name, app) in &apps {
            check_key(name).with_context(|| format!("app {name:?}"))?;
            ensure!(!app.redirect_uris.is_empty(), "{name}: no redirect_uris");
            for uri in &app.redirect_uris {
                let uri = Url::parse(uri).with_context(|| format!("{name}: {uri}"))?;
                // The code in this URL is what signs someone in.
                ensure!(
                    uri.scheme() == "https" || is_loopback(&uri),
                    "{name}: {uri} is not https"
                );
                ensure!(uri.fragment().is_none(), "{name}: {uri} has a fragment");
            }
            ensure!(
                hex::decode(&app.token_sha256).is_ok_and(|h| h.len() == 32)
                    && app.token_sha256 == app.token_sha256.to_lowercase(),
                "{name}: token_sha256 is not a lowercase SHA-256"
            );
            ensure!(
                tokens.insert(&app.token_sha256),
                "{name}: shares its token with another app"
            );
        }
        Ok(Registry(apps))
    }

    pub fn get(&self, name: &str) -> Option<&App> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &App)> {
        self.0.iter().map(|(name, app)| (name.as_str(), app))
    }

    /// The app that `token` belongs to.
    pub fn authenticate(&self, token: &str) -> Option<&str> {
        let hash = secret::hash(token);
        self.iter()
            .find(|(_, app)| bool::from(app.token_sha256.as_bytes().ct_eq(hash.as_bytes())))
            .map(|(name, _)| name)
    }
}

pub fn is_loopback(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// What an app declares when it starts. Sending a new one replaces the old:
/// a role that is gone stops granting anything, and a setting that is gone, or
/// whose stored value no longer fits, reads as its default.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub label: String,
    #[serde(default)]
    pub roles: BTreeMap<String, Role>,
    #[serde(default)]
    pub settings: BTreeMap<String, Setting>,
    #[serde(default)]
    pub notices: BTreeMap<String, Notice>,
}

/// A kind of notification the app sends, which people choose to get or not.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub label: String,
    /// The permission over somebody's data it takes to be told about them;
    /// without one, it is for people about themselves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    /// Shown to both people, so it should say what it allows: "Coach (read
    /// only)".
    pub label: String,
    /// Opaque to this service, reported to the app as given.
    pub can: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(rename = "enum", default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    String,
    Integer,
    Number,
    Boolean,
}

/// Settings are preferences. Anything longer is data, which belongs in the
/// app's own database.
const MAX_STRING_CHARS: usize = 500;
const MAX_LABEL_CHARS: usize = 60;
const MAX_DECLARED: usize = 50;

impl Setting {
    fn admits(&self, v: &Value) -> bool {
        let kind = match self.kind {
            Kind::String => v
                .as_str()
                .is_some_and(|s| s.chars().count() <= MAX_STRING_CHARS),
            Kind::Integer => v.is_i64(),
            Kind::Number => v.is_number(),
            Kind::Boolean => v.is_boolean(),
        };
        kind && self.options.as_ref().is_none_or(|o| o.contains(v))
    }
}

impl Manifest {
    pub fn check(&self) -> Result<()> {
        check_label(&self.label)?;
        ensure!(self.roles.len() <= MAX_DECLARED, "too many roles");
        ensure!(self.settings.len() <= MAX_DECLARED, "too many settings");
        ensure!(self.notices.len() <= MAX_DECLARED, "too many notices");
        for (name, notice) in &self.notices {
            check_key(name)
                .and_then(|()| check_label(&notice.label))
                .with_context(|| format!("notice {name:?}"))?;
        }
        for (name, role) in &self.roles {
            let check = || {
                check_key(name)?;
                check_label(&role.label)?;
                ensure!(role.can.len() <= MAX_DECLARED, "too many permissions");
                ensure!(!role.can.is_empty(), "grants nothing");
                Ok(())
            };
            check().with_context(|| format!("role {name:?}"))?;
        }
        for (name, setting) in &self.settings {
            let check = || {
                check_key(name)?;
                // Each option against the type alone.
                let bare = Setting {
                    options: None,
                    ..setting.clone()
                };
                for option in setting.options.iter().flatten() {
                    ensure!(bare.admits(option), "option {option} is the wrong type");
                }
                if let Some(default) = &setting.default {
                    ensure!(setting.admits(default), "default {default} is not allowed");
                }
                Ok(())
            };
            check().with_context(|| format!("setting {name:?}"))?;
        }
        Ok(())
    }

    /// Whether `values` may be stored.
    pub fn check_settings(&self, values: &Map<String, Value>) -> Result<()> {
        for (name, value) in values {
            match self.settings.get(name) {
                None => bail!("no setting {name:?}"),
                Some(s) if !s.admits(value) => bail!("setting {name:?} has a value it may not"),
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// The settings as the app should see them: what was stored, where it
    /// still fits, over the defaults.
    pub fn resolve_settings(&self, mut stored: Map<String, Value>) -> Map<String, Value> {
        self.settings
            .iter()
            .filter_map(|(name, setting)| {
                let value = stored
                    .remove(name)
                    .filter(|v| setting.admits(v))
                    .or_else(|| setting.default.clone())?;
                Some((name.clone(), value))
            })
            .collect()
    }
}

/// App, role and setting names: they go in URLs and form fields.
fn check_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty()
            && key.len() <= 40
            && key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b)),
        "a name must be 1 to 40 of a-z, 0-9, - and _"
    );
    Ok(())
}

fn check_label(label: &str) -> Result<()> {
    ensure!(
        !label.trim().is_empty() && label.chars().count() <= MAX_LABEL_CHARS,
        "a label must be 1 to {MAX_LABEL_CHARS} characters"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn registry(uri: &str, hash: &str) -> Result<Registry> {
        Registry::parse(
            &json!({"notes": {"url": "https://n.test/", "redirect_uris": [uri], "token_sha256": hash}})
                .to_string(),
        )
    }

    #[test]
    fn refuses_a_registry_that_could_leak_a_code() {
        let hash = secret::hash("t");
        assert!(registry("https://n.test/cb", &hash).is_ok());
        assert!(registry("http://localhost:1/cb", &hash).is_ok());
        assert!(registry("http://n.test/cb", &hash).is_err());
        assert!(registry("https://n.test/cb#x", &hash).is_err());
        // A token pasted where its hash belongs.
        assert!(registry("https://n.test/cb", "not-a-hash").is_err());
    }

    #[test]
    fn an_app_is_known_by_its_own_token() {
        let r = registry("https://n.test/cb", &secret::hash("t")).unwrap();
        assert_eq!(r.authenticate("t"), Some("notes"));
        assert_eq!(r.authenticate(""), None);
        // The hash is in a config file, so it must not work as the token.
        assert_eq!(r.authenticate(&secret::hash("t")), None);
    }

    fn manifest(settings: Value) -> Manifest {
        serde_json::from_value(json!({"label": "Notes", "settings": settings})).unwrap()
    }

    #[test]
    fn checks_a_manifest() {
        let ok = |s| manifest(s).check().is_ok();
        assert!(ok(
            json!({"unit": {"type": "string", "enum": ["kg", "lb"], "default": "kg"}})
        ));
        assert!(!ok(json!({"unit": {"type": "string", "enum": ["kg", 1]}})));
        assert!(!ok(
            json!({"unit": {"type": "string", "enum": ["kg"], "default": "st"}})
        ));
        assert!(!ok(json!({"n": {"type": "integer", "default": 1.5}})));
        assert!(!ok(json!({"Bad Name": {"type": "boolean"}})));
    }

    #[test]
    fn settings_follow_the_current_manifest() {
        let m = manifest(json!({
            "unit": {"type": "string", "enum": ["kg", "lb"], "default": "kg"},
            "bar": {"type": "number"},
        }));
        let map = |v: Value| v.as_object().unwrap().clone();
        assert!(
            m.check_settings(&map(json!({"unit": "lb", "bar": 20.5})))
                .is_ok()
        );
        assert!(m.check_settings(&map(json!({"unit": "st"}))).is_err());
        assert!(m.check_settings(&map(json!({"other": 1}))).is_err());
        // Stored under an older manifest: a value no longer allowed falls
        // back, and a setting that is gone is not reported.
        assert_eq!(
            m.resolve_settings(map(json!({"unit": "st", "gone": true, "bar": 25}))),
            map(json!({"unit": "kg", "bar": 25}))
        );
    }
}
