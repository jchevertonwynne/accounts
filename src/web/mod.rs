//! The public site: signing in, the account page, and handing a signed-in
//! person back to an app.
//!
//! Secrets in links (`t`) are in the query string rather than the path,
//! because homelab-rs puts a request's path, and not its query, on the span
//! it sends to Tempo.

mod cookies;
mod pages;
mod signin;

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Form, FromRequestParts, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use url::Url;

use crate::apps::Manifest;
use crate::db::Account;
use crate::{Login, Server};

pub fn router(server: &Server) -> Router {
    let site = Router::new()
        .route("/", get(home))
        .route("/style.css", get(stylesheet))
        .route("/copy.js", get(copy_script))
        .route("/login", get(signin::login))
        .route("/auth/google/callback", get(signin::google_callback))
        .route("/dev/login", post(signin::dev_login))
        .route("/logout", post(logout))
        .route("/logout/everywhere", post(logout_everywhere))
        .route("/authorize", get(authorize))
        .route("/name", post(rename))
        .route("/invite", get(show_invite))
        .route("/invites", post(create_invite))
        .route("/invites/withdraw", post(withdraw_invite))
        .route("/accounts/delete", get(show_delete).post(delete))
        .route("/accounts/disable", post(disable))
        .route("/accounts/enable", post(enable))
        .route("/share", get(show_share).post(accept_share))
        .route("/shares", post(create_share))
        .route("/shares/withdraw", post(withdraw_share))
        .route("/grants/revoke", post(revoke_grant))
        .fallback(|| async { Error::NotFound })
        .layer(DefaultBodyLimit::max(16 << 10))
        .layer(from_fn_with_state(server.clone(), guard));
    homelab::http::instrument(
        Router::new()
            .route("/healthz", get(healthz))
            .route("/metrics", get(homelab::metrics::handler))
            .merge(site)
            .with_state(server.clone()),
    )
}

/// What a person sees when something is refused.
pub enum Error {
    NotFound,
    Bad(&'static str),
    Forbidden(&'static str),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for Error {
    fn from(err: anyhow::Error) -> Self {
        Error::Internal(err)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, title, text) = match self {
            Error::NotFound => (
                StatusCode::NOT_FOUND,
                "Not found",
                "There is nothing here, or it isn't yours to see.",
            ),
            Error::Bad(text) => (StatusCode::BAD_REQUEST, "That didn't work", text),
            Error::Forbidden(text) => (StatusCode::FORBIDDEN, "You can't do that", text),
            Error::Internal(err) => {
                tracing::error!(error = format!("{err:#}"), "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong",
                    "It's a problem at our end. Try again in a minute.",
                )
            }
        };
        (status, pages::Message { title, text }.page()).into_response()
    }
}

/// Refuses what another site made the browser send, and sets the headers
/// every page has.
///
/// The session cookie is SameSite=Lax, which stops other sites but not the
/// other apps on jchevertonwynne.uk: to a browser they are the same site.
/// So a request that changes something must say it came from this very origin.
/// Every browser sends one of the two headers with a POST, so one with
/// neither is refused too. No GET may change anything on an account.
async fn guard(State(s): State<Server>, req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD);
    let mut res = if safe || same_origin(&req, &s.public_url) {
        next.run(req).await
    } else {
        tracing::warn!("refusing a cross-origin request");
        Error::Forbidden("That request came from another site.").into_response()
    };
    let headers = res.headers_mut();
    // Chrome applies form-action to where a form's redirects end up. Signing in
    // with Google starts from a link, but the development sign-in is a form,
    // and goes on to an app on another port.
    let csp = match &*s.login {
        Login::Google(_) => {
            "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; \
             frame-ancestors 'none'; base-uri 'none'"
        }
        Login::Dev => {
            "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self' http://localhost:*; \
             frame-ancestors 'none'; base-uri 'none'"
        }
    };
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, csp),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Not no-referrer: that also blanks the Origin of our own forms.
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    res
}

fn same_origin(req: &Request, public_url: &Url) -> bool {
    let get = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok());
    match get("sec-fetch-site") {
        Some(site) => site == "same-origin",
        None => get("origin") == Some(&public_url.origin().ascii_serialization()),
    }
}

async fn healthz() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        "ok\n",
    )
}

async fn stylesheet() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        include_str!("../../static/style.css"),
    )
}

async fn copy_script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        include_str!("../../static/copy.js"),
    )
}

/// Whoever is signed in, if anybody.
struct MaybeUser(Option<Account>);

impl FromRequestParts<Server> for MaybeUser {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, s: &Server) -> Result<Self, Error> {
        let account = match cookies::session(&parts.headers, s) {
            Some(token) => s.db.session(token, (s.now)()).await?,
            None => None,
        };
        Ok(MaybeUser(account))
    }
}

/// Whoever is signed in. Anyone else is refused.
struct User(Account);

impl FromRequestParts<Server> for User {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, s: &Server) -> Result<Self, Error> {
        match MaybeUser::from_request_parts(parts, s).await?.0 {
            Some(account) => Ok(User(account)),
            None => Err(Error::Forbidden(
                "You're signed out. Sign in and try again.",
            )),
        }
    }
}

/// The owner. To anyone else the route does not exist.
struct Owner;

impl FromRequestParts<Server> for Owner {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, s: &Server) -> Result<Self, Error> {
        match User::from_request_parts(parts, s).await?.0.owner {
            true => Ok(Owner),
            false => Err(Error::NotFound),
        }
    }
}

type Page = Result<Html<String>, Error>;
type Done = Result<Redirect, Error>;

const HOME: &str = "/";

#[derive(Deserialize)]
struct Link {
    #[serde(default)]
    t: String,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

fn found(changed: bool) -> Done {
    match changed {
        true => Ok(Redirect::to(HOME)),
        false => Err(Error::NotFound),
    }
}

async fn home(State(s): State<Server>, MaybeUser(user): MaybeUser) -> Page {
    let Some(user) = user else {
        return Ok(pages::Welcome {}.page());
    };
    let manifests = manifests(&s).await?;
    let overview = s.db.overview(user.clone(), (s.now)()).await?;
    Ok(pages::Home::new(&s, user, overview, &manifests).page())
}

/// What every configured app has declared. One that never has still appears,
/// under its own name.
async fn manifests(s: &Server) -> Result<BTreeMap<String, Manifest>, Error> {
    let mut all = BTreeMap::new();
    for (name, _) in s.apps.iter() {
        let manifest = s.db.manifest(name.to_string()).await?;
        all.insert(
            name.to_string(),
            manifest.unwrap_or_else(|| Manifest {
                label: name.to_string(),
                ..Default::default()
            }),
        );
    }
    Ok(all)
}

async fn logout(State(s): State<Server>, parts: Parts) -> Result<Response, Error> {
    if let Some(token) = cookies::session(&parts.headers, &s) {
        s.db.sign_out(token).await?;
    }
    Ok(cookies::clear_session(&s, Redirect::to(HOME)))
}

async fn logout_everywhere(State(s): State<Server>, User(user): User) -> Result<Response, Error> {
    s.db.sign_out_everywhere(user.id).await?;
    Ok(cookies::clear_session(&s, Redirect::to(HOME)))
}

#[derive(Deserialize)]
struct Authorize {
    #[serde(default)]
    app: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    code_challenge: String,
}

/// Where an app sends someone to sign in. They come back to `redirect_uri`
/// with a code the app trades for a session on the internal API, and with
/// `state`, by which the app knows it asked.
///
/// There is no consent page: every app here is ours, and an app learns a
/// name and an id, never the email address.
async fn authorize(
    State(s): State<Server>,
    MaybeUser(user): MaybeUser,
    Query(q): Query<Authorize>,
    parts: Parts,
) -> Result<Redirect, Error> {
    // Before anything else, and answered here rather than by a redirect: a
    // return address nobody registered is one not to send anyone to.
    let known = s
        .apps
        .get(&q.app)
        .is_some_and(|app| app.redirect_uris.contains(&q.redirect_uri));
    // A SHA-256 in base64url is 43 characters.
    if !known || q.state.is_empty() || q.state.len() > 512 || q.code_challenge.len() != 43 {
        return Err(Error::Bad("The app sent a sign-in request we can't use."));
    }
    let session = cookies::session(&parts.headers, &s).filter(|_| user.is_some());
    let Some(session) = session else {
        return Ok(signin::login_then(&parts.uri.to_string()));
    };
    let code =
        s.db.create_code(
            session,
            q.app,
            q.redirect_uri.clone(),
            q.code_challenge,
            (s.now)(),
        )
        .await?;
    let mut url = Url::parse(&q.redirect_uri).map_err(anyhow::Error::from)?;
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);
    Ok(Redirect::to(url.as_str()))
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

impl Name {
    fn check(self) -> Result<String, Error> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 40 || name.chars().any(char::is_control) {
            return Err(Error::Bad("A name needs 1 to 40 characters."));
        }
        Ok(name.to_string())
    }
}

async fn rename(State(s): State<Server>, User(user): User, Form(name): Form<Name>) -> Done {
    s.db.rename(user.id, name.check()?).await?;
    Ok(Redirect::to(HOME))
}

/// Looking at an invite does not use it, so a chat app fetching a preview of
/// the link is harmless. Signing in with it does.
async fn show_invite(
    State(s): State<Server>,
    MaybeUser(user): MaybeUser,
    Query(link): Query<Link>,
) -> Page {
    if user.is_some() {
        return Err(Error::Bad(
            "You already have an account, so this invite is still unused. \
             Send it to whoever it's for.",
        ));
    }
    let Some(invite) = s.db.invite(link.t.clone(), (s.now)()).await? else {
        return Err(Error::Bad(signin::BAD_INVITE));
    };
    Ok(pages::Invited {
        name: invite.name,
        token: link.t,
    }
    .page())
}

/// The link is shown once, on this page: only its hash is kept.
async fn create_invite(State(s): State<Server>, _: Owner, Form(name): Form<Name>) -> Page {
    let name = name.check()?;
    let token = s.db.create_invite(name.clone(), (s.now)()).await?;
    Ok(pages::NewLink {
        title: "Invite ready",
        text: format!("Send this link to {name}. They'll sign in with Google to get an account."),
        link: s.link("/invite", &token),
    }
    .page())
}

async fn withdraw_invite(State(s): State<Server>, _: Owner, Form(f): Form<Id>) -> Done {
    found(s.db.withdraw_invite(f.id).await?)
}

async fn disable(State(s): State<Server>, _: Owner, Form(f): Form<Id>) -> Done {
    found(s.db.set_disabled(f.id, true, (s.now)()).await?)
}

async fn enable(State(s): State<Server>, _: Owner, Form(f): Form<Id>) -> Done {
    found(s.db.set_disabled(f.id, false, (s.now)()).await?)
}

/// Whose account a deletion is of: the person's own with no id, and with one,
/// somebody else's, which takes being the owner.
async fn to_delete(s: &Server, user: Account, id: &str) -> Result<Account, Error> {
    let account = if id.is_empty() || id == user.id {
        user
    } else if user.owner {
        s.db.account(id.to_string()).await?.ok_or(Error::NotFound)?
    } else {
        return Err(Error::NotFound);
    };
    if account.owner {
        return Err(Error::Bad(
            "The owner's account can't be deleted: nobody else could invite people.",
        ));
    }
    Ok(account)
}

#[derive(Deserialize)]
struct Delete {
    #[serde(default)]
    id: String,
    #[serde(default)]
    confirm: String,
}

async fn show_delete(State(s): State<Server>, User(user): User, Query(q): Query<Delete>) -> Page {
    let mine = user.id.clone();
    let account = to_delete(&s, user, &q.id).await?;
    Ok(pages::Delete {
        own: account.id == mine,
        apps: manifests(&s)
            .await?
            .into_values()
            .map(|m| m.label)
            .collect(),
        account,
    }
    .page())
}

async fn delete(
    State(s): State<Server>,
    User(user): User,
    Form(f): Form<Delete>,
) -> Result<Response, Error> {
    let mine = user.id.clone();
    let account = to_delete(&s, user, &f.id).await?;
    if f.confirm.trim() != "DELETE" {
        return Err(Error::Bad(
            "Nothing was deleted. Type DELETE, in capitals, to confirm.",
        ));
    }
    let own = account.id == mine;
    if !s.db.delete_account(account.id, (s.now)()).await? {
        return Err(Error::NotFound);
    }
    if !own {
        return Ok(Redirect::to(HOME).into_response());
    }
    let page = pages::Message {
        title: "Your account is deleted",
        text: "You're signed out everywhere, and the apps are deleting what they had of yours.",
    }
    .page();
    Ok(cookies::clear_session(&s, page))
}

#[derive(Deserialize)]
struct NewShare {
    /// "app/role", one value so that the page needs no script to keep two
    /// lists in step.
    role: String,
}

async fn create_share(State(s): State<Server>, User(user): User, Form(f): Form<NewShare>) -> Page {
    let manifests = manifests(&s).await?;
    let chosen = f.role.split_once('/').and_then(|(app, role)| {
        let manifest = manifests.get(app)?;
        Some((app, role, manifest, manifest.roles.get(role)?))
    });
    let Some((app, name, manifest, role)) = chosen else {
        return Err(Error::Bad("That isn't something you can share."));
    };
    let token =
        s.db.create_share(user.id, app.into(), name.into(), (s.now)())
            .await?;
    Ok(pages::NewLink {
        title: "Link ready",
        text: format!(
            "Whoever opens this link first becomes {} for your {}. \
             They need an account here already.",
            role.label, manifest.label
        ),
        link: s.link("/share", &token),
    }
    .page())
}

const BAD_SHARE: &str = "This link has been used, withdrawn or has expired. Ask for a new one.";

async fn show_share(
    State(s): State<Server>,
    MaybeUser(user): MaybeUser,
    Query(link): Query<Link>,
    parts: Parts,
) -> Result<Response, Error> {
    let Some(user) = user else {
        return Ok(signin::login_then(&parts.uri.to_string()).into_response());
    };
    let Some(share) = s.db.share(link.t.clone(), (s.now)()).await? else {
        return Err(Error::Bad(BAD_SHARE));
    };
    if share.subject == user.id {
        return Err(Error::Bad(
            "This is your own link. Send it to the person you want to share with.",
        ));
    }
    let manifests = manifests(&s).await?;
    // The app may have dropped the role since the link was made.
    let labels = manifests
        .get(&share.app)
        .and_then(|m| Some((m.label.clone(), m.roles.get(&share.role)?.label.clone())));
    let Some((app, role)) = labels else {
        return Err(Error::Bad(BAD_SHARE));
    };
    Ok(pages::Offered {
        from: share.subject_name,
        app,
        role,
        token: link.t,
    }
    .page()
    .into_response())
}

async fn accept_share(State(s): State<Server>, User(user): User, Form(link): Form<Link>) -> Done {
    match s.db.accept_share(link.t, user.id, (s.now)()).await? {
        true => Ok(Redirect::to(HOME)),
        false => Err(Error::Bad(BAD_SHARE)),
    }
}

async fn withdraw_share(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    found(s.db.withdraw_share(f.id, user.id).await?)
}

async fn revoke_grant(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    found(s.db.revoke_grant(f.id, user.id).await?)
}
