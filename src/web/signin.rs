//! Signing in, with Google or, on a developer's machine, by saying who you
//! are.

use axum::extract::{Form, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::{AGREE, Error, HOME, cookies, pages};
use crate::db::SignIn;
use crate::google::Identity;
use crate::{Login, Server, secret};

pub const BAD_INVITE: &str =
    "This invite has been used, withdrawn or has expired. Ask for a new one.";
const START_AGAIN: &str = "That sign-in took too long or was started in another tab. Start again.";

/// What a sign-in is for, once it is done.
#[derive(Default, Serialize, Deserialize)]
pub struct Purpose {
    /// A path on this site.
    #[serde(default)]
    next: String,
    #[serde(default)]
    invite: String,
}

/// A sign-in that is at Google. Kept in the browser's cookie, so a visitor who
/// never finishes leaves nothing behind here, and nobody else's browser can
/// finish it. Everything in it is the browser's own business; `next` is the
/// one part that could do harm, and is checked when it is used.
#[derive(Serialize, Deserialize)]
struct Pending {
    state: String,
    nonce: String,
    verifier: String,
    purpose: Purpose,
}

pub fn login_then(next: &str) -> Redirect {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("next", next)
        .finish();
    Redirect::to(&format!("/login?{query}"))
}

/// `next` if it is a path on this site. "//evil.test" and "/\evil.test" are
/// other sites to a browser.
fn local(next: &str) -> &str {
    let ok = next.starts_with('/')
        && !next[1..].starts_with(['/', '\\'])
        && next.bytes().all(|b| b.is_ascii_graphic());
    if ok { next } else { HOME }
}

pub async fn login(State(s): State<Server>, Query(purpose): Query<Purpose>) -> Response {
    let google = match &*s.login {
        Login::Google(google) => google,
        Login::Dev => return pages::DevLogin::from(purpose).page().into_response(),
    };
    let pending = Pending {
        state: secret::token(),
        nonce: secret::token(),
        verifier: secret::token(),
        purpose,
    };
    let url = google.authorize_url(&pending.state, &pending.nonce, &pending.verifier);
    let value = serde_json::to_vec(&pending).expect("strings serialize");
    cookies::set_sign_in(&s, &URL_SAFE_NO_PAD.encode(value), Redirect::to(&url))
}

#[derive(Deserialize)]
pub struct Callback {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
}

pub async fn google_callback(
    State(s): State<Server>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Result<Response, Error> {
    let Login::Google(google) = &*s.login else {
        return Err(Error::NotFound);
    };
    let pending = cookies::sign_in(&headers, &s)
        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
        .and_then(|v| serde_json::from_slice::<Pending>(&v).ok())
        // Otherwise a link could sign someone in as whoever made it.
        .filter(|p| p.state == q.state)
        .ok_or(Error::Bad(START_AGAIN))?;
    if q.code.is_empty() {
        return Err(Error::Bad("Google didn't sign you in. Start again."));
    }
    let who = google
        .identify(&q.code, &pending.nonce, &pending.verifier, (s.now)())
        .await
        .map_err(|err| Error::Internal(err.context("sign in with Google")))?;
    let res = finish(&s, "google", who, pending.purpose).await?;
    Ok(cookies::clear_sign_in(&s, res))
}

#[derive(Deserialize)]
pub struct Dev {
    email: String,
    next: String,
    invite: String,
}

pub async fn dev_login(State(s): State<Server>, Form(f): Form<Dev>) -> Result<Response, Error> {
    if !matches!(*s.login, Login::Dev) {
        return Err(Error::NotFound);
    }
    let email = homelab::access::normalize_email(&f.email);
    let who = Identity {
        subject: email.clone(),
        email,
    };
    let purpose = Purpose {
        next: f.next,
        invite: f.invite,
    };
    finish(&s, "dev", who, purpose).await
}

async fn finish(
    s: &Server,
    provider: &'static str,
    who: Identity,
    purpose: Purpose,
) -> Result<Response, Error> {
    let invite = Some(purpose.invite).filter(|i| !i.is_empty());
    // An invite can come with things to agree to; that page goes on home if not.
    let next = match invite {
        Some(_) => AGREE,
        None => local(&purpose.next),
    };
    match s.db.sign_in(provider, who, invite, (s.now)()).await? {
        SignIn::Ok(token) => Ok(cookies::set_session(s, &token, Redirect::to(next))),
        SignIn::NoAccount => Err(Error::Forbidden(
            "There's no account for that Google login, and accounts are by \
             invitation. If you have an invite, open its link and sign in from there.",
        )),
        SignIn::BadInvite => Err(Error::Bad(BAD_INVITE)),
        SignIn::Disabled => Err(Error::Forbidden("This account has been disabled.")),
    }
}

impl From<Purpose> for pages::DevLogin {
    fn from(p: Purpose) -> Self {
        pages::DevLogin {
            next: p.next,
            invite: p.invite,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::local;

    #[test]
    fn only_returns_to_this_site() {
        assert_eq!(local("/share?t=x"), "/share?t=x");
        assert_eq!(local("/"), "/");
        for next in [
            "",
            "https://evil.test/",
            "//evil.test",
            "/\\evil.test",
            "/\t/evil.test",
            "javascript:x",
        ] {
            assert_eq!(local(next), "/", "{next:?}");
        }
    }
}
