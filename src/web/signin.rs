//! Signing in, with Google, a passkey or, on a developer's machine, by saying
//! who you are.

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::{AGREE, Error, HOME, User, cookies, pages};
use crate::db::{SignIn, Ticket};
use crate::google::Identity;
use crate::passkey::{For, Made, Signed};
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

/// The choice of how.
pub async fn login(State(s): State<Server>, Query(purpose): Query<Purpose>) -> Html<String> {
    pages::Welcome {
        passkey: pages::UsePasskey::new(&s, purpose.next),
    }
    .page()
}

pub async fn google(State(s): State<Server>, Query(purpose): Query<Purpose>) -> Response {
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
    let res = finish(&s, "google", who, pending.purpose, device(&headers)).await?;
    Ok(cookies::clear_sign_in(&s, res))
}

#[derive(Deserialize)]
pub struct Dev {
    email: String,
    next: String,
    invite: String,
}

pub async fn dev_login(
    State(s): State<Server>,
    headers: HeaderMap,
    Form(f): Form<Dev>,
) -> Result<Response, Error> {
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
    finish(&s, "dev", who, purpose, device(&headers)).await
}

async fn finish(
    s: &Server,
    provider: &'static str,
    who: Identity,
    purpose: Purpose,
    device: &'static str,
) -> Result<Response, Error> {
    let invite = Some(purpose.invite).filter(|i| !i.is_empty());
    // An invite can come with things to agree to; that page goes on home if not.
    let next = match invite {
        Some(_) => AGREE,
        None => local(&purpose.next),
    };
    let done =
        s.db.sign_in(provider, who, invite, device, (s.now)())
            .await?;
    signed_in(s, done, next, NO_GOOGLE)
}

const NO_GOOGLE: &str = "There's no account for that Google login, and accounts are by \
     invitation. If you have an invite, open its link and sign in from there. \
     If you made a passkey, sign in with that.";
const NO_PASSKEY: &str = "That passkey isn't for an account here any more. Sign in another \
     way, or ask whoever runs this for a new sign-in link.";
const BAD_PASSKEY: &str =
    "That passkey didn't work, or the page was open for too long. Go back and try again.";

fn signed_in(
    s: &Server,
    done: SignIn,
    next: &str,
    no_account: &'static str,
) -> Result<Response, Error> {
    match done {
        SignIn::Ok(token) => Ok(cookies::set_session(s, &token, Redirect::to(next))),
        SignIn::NoAccount => Err(Error::Forbidden(no_account)),
        SignIn::BadInvite => Err(Error::Bad(BAD_INVITE)),
        SignIn::Disabled => Err(Error::Forbidden("This account has been disabled.")),
    }
}

/// Says why in the log alone: what is wrong is never anything they can put
/// right but by trying again.
fn refused(err: anyhow::Error) -> Error {
    tracing::warn!(error = format!("{err:#}"), "refusing a passkey");
    Error::Bad(BAD_PASSKEY)
}

#[derive(Deserialize)]
pub struct PasskeySignIn {
    next: String,
    #[serde(flatten)]
    signed: Signed,
}

pub async fn passkey_sign_in(
    State(s): State<Server>,
    headers: HeaderMap,
    Form(f): Form<PasskeySignIn>,
) -> Result<Response, Error> {
    let credential = f.signed.credential.clone();
    let Some(key) = s.db.passkey(credential.clone()).await? else {
        return Err(Error::Forbidden(NO_PASSKEY));
    };
    s.passkeys
        .signed(&key, &f.signed, (s.now)())
        .map_err(refused)?;
    let done =
        s.db.sign_in_with(credential, device(&headers), (s.now)())
            .await?;
    signed_in(&s, done, local(&f.next), NO_PASSKEY)
}

pub async fn add_passkey(
    State(s): State<Server>,
    User(user): User,
    headers: HeaderMap,
    Form(made): Form<Made>,
) -> Result<Redirect, Error> {
    let now = (s.now)();
    let key = s
        .passkeys
        .made(For::Account(&user.id), &made, now)
        .map_err(refused)?;
    let device = device(&headers);
    let name = made.keeper().unwrap_or(device);
    match s.db.add_passkey(user.id, key, name, device, now).await? {
        true => Ok(Redirect::to("/#signing-in")),
        false => Err(Error::Bad(
            "You have as many passkeys as you can. Remove one you don't use.",
        )),
    }
}

/// A new account, from an invite.
pub async fn join(
    State(s): State<Server>,
    headers: HeaderMap,
    Form(made): Form<Made>,
) -> Result<Response, Error> {
    let now = (s.now)();
    let key = s
        .passkeys
        .made(For::Invite(&made.ticket), &made, now)
        .map_err(refused)?;
    let device = device(&headers);
    let name = made.keeper().unwrap_or(device);
    let ticket = Ticket::Invite(made.ticket);
    let done = s.db.redeem(ticket, key, name, device, now).await?;
    signed_in(&s, done, AGREE, NO_PASSKEY)
}

pub const BAD_RECOVERY: &str =
    "This link has been used, replaced or has expired. Ask for a new one.";

/// Back in to an account, from a link the owner made.
pub async fn recover(
    State(s): State<Server>,
    headers: HeaderMap,
    Form(made): Form<Made>,
) -> Result<Response, Error> {
    let now = (s.now)();
    let key = s
        .passkeys
        .made(For::Recovery(&made.ticket), &made, now)
        .map_err(refused)?;
    let device = device(&headers);
    let name = made.keeper().unwrap_or(device);
    let ticket = Ticket::Recovery(made.ticket);
    match s.db.redeem(ticket, key, name, device, now).await? {
        SignIn::BadInvite => Err(Error::Bad(BAD_RECOVERY)),
        done => signed_in(&s, done, HOME, NO_PASSKEY),
    }
}

/// What kind of device this is.
pub fn device(headers: &HeaderMap) -> &'static str {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    // In this order: an Android phone says Linux as well.
    [
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("CrOS", "Chromebook"),
        ("Macintosh", "Mac"),
        ("Windows", "Windows"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find_map(|(says, name)| agent.contains(says).then_some(name))
    .unwrap_or("Passkey")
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
