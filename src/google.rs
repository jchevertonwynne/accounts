//! Signing in with Google: OpenID Connect's authorization code flow, with
//! PKCE, asking for an email address and nothing else.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use url::Url;

use crate::secret;

/// Who Google says someone is.
#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    /// Google's permanent id for the person. An email address can move to
    /// somebody else; this cannot.
    pub subject: String,
    pub email: String,
}

#[derive(Clone)]
pub struct Google {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    authorize_url: Url,
    token_url: Url,
    http: reqwest::Client,
}

impl Google {
    pub fn new(client_id: String, client_secret: String, redirect_uri: String) -> Google {
        Google {
            client_id,
            client_secret,
            redirect_uri,
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth"
                .parse()
                .expect("a URL"),
            token_url: "https://oauth2.googleapis.com/token"
                .parse()
                .expect("a URL"),
            http: reqwest::Client::builder()
                .tls_backend_preconfigured(tls())
                .timeout(Duration::from_secs(10))
                // The request carries the client secret; it goes where it was
                // sent or nowhere.
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("an HTTPS client with compiled-in roots always builds"),
        }
    }

    #[cfg(test)]
    pub fn with_token_url(mut self, url: Url) -> Google {
        self.token_url = url;
        self
    }

    /// Where to send the browser.
    pub fn authorize_url(&self, state: &str, nonce: &str, verifier: &str) -> String {
        let mut url = self.authorize_url.clone();
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid email")
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", &secret::challenge(verifier))
            .append_pair("code_challenge_method", "S256")
            // Otherwise a phone with two Google accounts silently uses
            // whichever it used last, which may not be the invited one.
            .append_pair("prompt", "select_account");
        url.into()
    }

    /// Trades the code Google sent the browser back with for who it was.
    pub async fn identify(
        &self,
        code: &str,
        nonce: &str,
        verifier: &str,
        now: i64,
    ) -> Result<Identity> {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("client_id", &self.client_id)
            .append_pair("client_secret", &self.client_secret)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("code_verifier", verifier)
            .finish();
        let res = self
            .http
            .post(self.token_url.clone())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .context("ask Google for the token")?;
        let status = res.status();
        let body = res.bytes().await.context("read Google's token response")?;
        if !status.is_success() {
            // {"error": "invalid_client", ...}: which of the settings is
            // wrong. Only that field, as the rest is not ours to log.
            let error = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_default();
            return Err(anyhow!("Google answered {status}: {error:?}"));
        }
        #[derive(Deserialize)]
        struct Token {
            id_token: String,
        }
        let token: Token = serde_json::from_slice(&body).context("parse Google's response")?;
        self.check(&token.id_token, nonce, now)
    }

    /// Reads the ID token. Its signature is not checked, which the
    /// specification allows for exactly this case (OpenID Connect Core
    /// 3.1.3.7, point 6): it came straight from Google over TLS, not through
    /// the browser. A token from anywhere else must never be passed here.
    fn check(&self, id_token: &str, nonce: &str, now: i64) -> Result<Identity> {
        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            aud: String,
            exp: i64,
            nonce: Option<String>,
            sub: String,
            email: Option<String>,
            #[serde(default)]
            email_verified: bool,
        }
        let payload = id_token.split('.').nth(1).context("not a JWT")?;
        let payload = URL_SAFE_NO_PAD.decode(payload).context("not a JWT")?;
        let claims: Claims = serde_json::from_slice(&payload).context("parse the ID token")?;
        ensure!(
            matches!(
                claims.iss.as_str(),
                "https://accounts.google.com" | "accounts.google.com"
            ),
            "the ID token is not from Google"
        );
        ensure!(
            claims.aud == self.client_id,
            "the ID token is for another client"
        );
        ensure!(claims.exp > now, "the ID token has expired");
        ensure!(
            claims.nonce.as_deref() == Some(nonce),
            "the ID token is for another sign-in"
        );
        ensure!(claims.email_verified, "the email address is not verified");
        ensure!(!claims.sub.is_empty(), "the ID token names nobody");
        let email = claims.email.context("the ID token has no email address")?;
        Ok(Identity {
            subject: claims.sub,
            email: homelab::access::normalize_email(&email),
        })
    }
}

/// Verifies against Mozilla's roots, compiled into the binary. reqwest would
/// otherwise read the system's store, and a scratch image has none.
fn tls() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Deprecated for lacking post-quantum key exchange, which rustls offers
    // only through aws-lc-rs; Cargo.toml says why this is built on ring.
    #[expect(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_every_claim() {
        let google = Google::new("us".into(), "s".into(), "https://a.test/cb".into());
        let good = json!({
            "iss": "https://accounts.google.com", "aud": "us", "exp": 100,
            "nonce": "n", "sub": "1", "email": "Sam@X.com", "email_verified": true,
        });
        let check = |claims: &serde_json::Value| {
            let jwt = format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims.to_string()));
            google.check(&jwt, "n", 99)
        };
        assert_eq!(check(&good).unwrap().email, "sam@x.com");
        for (claim, bad) in [
            ("iss", json!("https://evil.test")),
            ("aud", json!("them")),
            ("exp", json!(99)),
            ("nonce", json!("other")),
            ("nonce", json!(null)),
            ("sub", json!("")),
            ("email", json!(null)),
            ("email_verified", json!(false)),
        ] {
            let mut claims = good.clone();
            claims[claim] = bad;
            assert!(check(&claims).is_err(), "{claim} was not checked");
        }
        assert!(google.check("junk", "n", 0).is_err());
    }
}
