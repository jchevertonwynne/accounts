//! The public site: signing in, the account page, and handing a signed-in
//! person back to an app.
//!
//! Secrets in links (`t`) are in the query string rather than the path,
//! because homelab-rs puts a request's path, and not its query, on the span
//! it sends to Tempo.

mod cookies;
mod history;
mod pages;
mod signin;

pub use history::sentence;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Form, FromRequestParts, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use homelab::etag;
use serde::Deserialize;
use url::Url;

use crate::Server;
use crate::apps::{Manifest, Registry};
use crate::audit::By;
use crate::db::{Account, Offer, Target, Wanted};
use crate::notify;
use crate::passkey::For;
use homelab::push::{Keys, Subscription};

pub fn router(server: &Server) -> Router {
    let site = Router::new()
        .route("/", get(home))
        .route("/style.css", get(stylesheet))
        .route("/copy.js", get(copy_script))
        .route("/passkey.js", get(passkey_script))
        .route("/history.js", get(history_script))
        .route("/history", get(history::show))
        .route("/login", get(signin::login))
        .route("/login/google", get(signin::google))
        .route("/auth/google/callback", get(signin::google_callback))
        .route("/dev/login", post(signin::dev_login))
        .route("/passkeys", post(signin::add_passkey))
        .route("/passkeys/sign-in", post(signin::passkey_sign_in))
        .route("/passkeys/join", post(signin::join))
        .route("/passkeys/recover", post(signin::recover))
        .route("/passkeys/remove", post(remove_passkey))
        .route("/passkeys/rename", post(rename_passkey))
        .route("/recover", get(show_recover))
        .route("/notifications", post(choose_notices))
        .route("/notifications/devices", post(add_device))
        .route("/notifications/devices/remove", post(remove_device))
        .route("/push.js", get(push_script))
        .route("/sw.js", get(service_worker))
        .route("/manifest.json", get(web_manifest))
        .route("/icon.svg", get(icon))
        .route("/icon-180.png", get(icon_png))
        .route("/logout", post(logout))
        .route("/logout/everywhere", post(logout_everywhere))
        .route("/authorize", get(authorize))
        .route("/name", post(rename))
        .route("/invite", get(show_invite))
        .route("/invites/new", get(new_invite))
        .route("/invites", post(create_invite))
        .route("/invites/withdraw", post(withdraw_invite))
        .route("/accounts/delete", get(show_delete).post(delete))
        .route("/accounts/disable", post(disable))
        .route("/accounts/enable", post(enable))
        .route("/accounts/invites", post(set_invite_limit))
        .route("/accounts/recover", post(create_recovery))
        .route("/connect", get(show_connect).post(accept_connect))
        .route("/links/new", get(new_link))
        .route("/links", post(create_link))
        .route("/agree", get(show_agree).post(agree))
        .route("/links/withdraw", post(withdraw_link))
        .route("/person", get(show_person))
        .route("/person/disconnect", post(disconnect))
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
    let csp = HeaderValue::from_str(&csp(&s.apps)).expect("origins are ASCII");
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    for (name, value) in [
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

/// Chrome applies form-action to where a form's redirects end up, and signing
/// in with a passkey is a form that goes on to whichever app sent them here.
fn csp(apps: &Registry) -> String {
    let apps: BTreeSet<String> = apps
        .iter()
        .flat_map(|(_, app)| &app.redirect_uris)
        .filter_map(|uri| Some(Url::parse(uri).ok()?.origin().ascii_serialization()))
        .collect();
    let apps: String = apps.iter().flat_map(|origin| [" ", origin]).collect();
    format!(
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; \
         manifest-src 'self'; form-action 'self'{apps}; \
         frame-ancestors 'none'; base-uri 'none'"
    )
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

/// The files the pages use. A browser, and Cloudflare, ask before using a
/// copy they kept, so a new page never comes with an old stylesheet.
async fn stylesheet(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/style.css");
    etag::serve_bytes(&headers, "text/css; charset=utf-8", file, &etag::of(file))
}

async fn copy_script(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/copy.js");
    let kind = "text/javascript; charset=utf-8";
    etag::serve_bytes(&headers, kind, file, &etag::of(file))
}

async fn history_script(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/history.js");
    let kind = "text/javascript; charset=utf-8";
    etag::serve_bytes(&headers, kind, file, &etag::of(file))
}

async fn push_script(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/push.js");
    let kind = "text/javascript; charset=utf-8";
    etag::serve_bytes(&headers, kind, file, &etag::of(file))
}

/// At the root, since a service worker is only for what is under it.
async fn service_worker(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/sw.js");
    let kind = "text/javascript; charset=utf-8";
    etag::serve_bytes(&headers, kind, file, &etag::of(file))
}

/// An iPhone only notifies from a page on its Home Screen, which takes this.
async fn web_manifest(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/manifest.json");
    etag::serve_bytes(&headers, "application/manifest+json", file, &etag::of(file))
}

async fn icon(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/icon.svg");
    etag::serve_bytes(&headers, "image/svg+xml", file, &etag::of(file))
}

async fn icon_png(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/icon-180.png");
    etag::serve_bytes(&headers, "image/png", file, &etag::of(file))
}

async fn passkey_script(headers: HeaderMap) -> Response {
    let file = include_bytes!("../../static/passkey.js");
    let kind = "text/javascript; charset=utf-8";
    etag::serve_bytes(&headers, kind, file, &etag::of(file))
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
struct Owner(Account);

impl FromRequestParts<Server> for Owner {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, s: &Server) -> Result<Self, Error> {
        let user = User::from_request_parts(parts, s).await?.0;
        match user.owner {
            true => Ok(Owner(user)),
            false => Err(Error::NotFound),
        }
    }
}

/// Someone who may invite people. To anyone else the route does not exist.
struct Inviter(Account);

impl FromRequestParts<Server> for Inviter {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, s: &Server) -> Result<Self, Error> {
        let user = User::from_request_parts(parts, s).await?.0;
        match user.invites() {
            true => Ok(Inviter(user)),
            false => Err(Error::NotFound),
        }
    }
}

type Page = Result<Html<String>, Error>;
type Done = Result<Redirect, Error>;

const HOME: &str = "/";
const AGREE: &str = "/agree";

#[derive(Deserialize)]
struct Link {
    #[serde(default)]
    t: String,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

/// Back to that account in the owner's list, rather than the top of the page.
fn found_account(changed: bool, id: &str) -> Done {
    match changed {
        true => Ok(Redirect::to(&format!("/#a-{id}"))),
        false => Err(Error::NotFound),
    }
}

fn found(changed: bool) -> Done {
    match changed {
        true => Ok(Redirect::to(HOME)),
        false => Err(Error::NotFound),
    }
}

async fn home(State(s): State<Server>, MaybeUser(user): MaybeUser) -> Page {
    let Some(user) = user else {
        return Ok(pages::Welcome {
            passkey: pages::UsePasskey::new(&s, String::new()),
        }
        .page());
    };
    let manifests = manifests(&s).await?;
    let overview = s.db.overview(user.clone(), (s.now)()).await?;
    let ways = s.db.ways(user.id.clone()).await?;
    let notices = pages::Notices::new(
        &user,
        &overview,
        s.db.devices(user.id.clone()).await?,
        &manifests,
        s.push.public_key(),
    );
    Ok(pages::Home::new(&s, user, overview, ways, notices, &manifests).page())
}

const NOTIFICATIONS: &str = "/#notifications";

/// `shown` is every choice that was on the page and `on` those ticked, each an
/// app and a kind, so that one the page did not have is left as it was.
async fn choose_notices(
    State(s): State<Server>,
    User(user): User,
    Form(form): Form<Vec<(String, String)>>,
) -> Done {
    let on: HashSet<&String> = form
        .iter()
        .filter_map(|(k, v)| (k == "on").then_some(v))
        .collect();
    let choices = form
        .iter()
        .filter(|(k, _)| k == "shown")
        .filter_map(|(_, v)| {
            let (app, kind) = v.split_once('/')?;
            Some(Wanted {
                app: app.into(),
                kind: kind.into(),
                wanted: on.contains(v),
            })
        });
    // Only what there is to choose, so that nobody fills the table.
    let manifests = manifests(&s).await?;
    let known = |w: &Wanted| match w.app.as_str() {
        notify::SITE => notify::OWN.iter().any(|(kind, _)| *kind == w.kind),
        app => manifests
            .get(app)
            .is_some_and(|m| m.notices.contains_key(&w.kind)),
    };
    s.db.set_wanted(user.id, choices.filter(known).collect())
        .await?;
    Ok(Redirect::to(NOTIFICATIONS))
}

#[derive(Deserialize)]
struct NewDevice {
    endpoint: String,
    p256dh: String,
    auth: String,
}

async fn add_device(
    State(s): State<Server>,
    User(user): User,
    headers: HeaderMap,
    Form(f): Form<NewDevice>,
) -> Done {
    let to = Subscription {
        endpoint: f.endpoint,
        keys: Keys {
            p256dh: f.p256dh,
            auth: f.auth,
        },
    };
    if !to.is_valid() {
        return Err(Error::Bad("This browser's notifications aren't supported."));
    }
    let session = cookies::session(&headers, &s).unwrap_or_default();
    let name = signin::device(&headers);
    s.db.add_device(user.id, session, to.clone(), name, (s.now)())
        .await?;
    let hello = notify::Message {
        title: "Notifications are on".into(),
        body: "You can choose what you're told about.".into(),
        url: s
            .public_url
            .join(NOTIFICATIONS)
            .map_err(anyhow::Error::from)?
            .into(),
        urgent: true,
    };
    notify::send(&s, vec![Target { subscription: to }], &hello);
    Ok(Redirect::to(NOTIFICATIONS))
}

/// One that has gone already, as a phone can by itself, is no error.
async fn remove_device(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    s.db.remove_device(user.id, f.id).await?;
    Ok(Redirect::to(NOTIFICATIONS))
}

#[derive(Deserialize)]
struct PasskeyName {
    id: String,
    name: String,
}

async fn rename_passkey(
    State(s): State<Server>,
    User(user): User,
    Form(f): Form<PasskeyName>,
) -> Done {
    let name = Name { name: f.name }.check()?;
    match s.db.rename_passkey(user.id, f.id, name).await? {
        true => Ok(Redirect::to("/#signing-in")),
        false => Err(Error::NotFound),
    }
}

async fn remove_passkey(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    match s.db.remove_passkey(user.id, f.id, (s.now)()).await? {
        true => Ok(Redirect::to("/#signing-in")),
        false => Err(Error::NotFound),
    }
}

/// The owner lets somebody who has lost their way in make a new one. Only the
/// owner: whoever has the link has the account.
async fn create_recovery(State(s): State<Server>, Owner(me): Owner, Form(f): Form<Id>) -> Page {
    let now = (s.now)();
    let account = s.db.account(f.id.clone()).await?.ok_or(Error::NotFound)?;
    let token = s.db.create_recovery(f.id, By::here(&me.id, now)).await?;
    let token = token.ok_or(Error::NotFound)?;
    let name = account.name;
    Ok(pages::NewLink {
        title: "Sign-in link ready",
        message: format!(
            "Here's your link to get back in, {name}. It's only for you, and works for a day."
        ),
        life: "a day",
        another: None,
        text: format!(
            "Send this to {name} and nobody else: whoever opens it can sign in as them. \
             Any other way they have of signing in still works."
        ),
        link: s.link("/recover", &token),
    }
    .page())
}

/// Like an invite, looking does not use it.
async fn show_recover(
    State(s): State<Server>,
    MaybeUser(user): MaybeUser,
    Query(link): Query<Link>,
) -> Page {
    let Some(account) = s.db.recovery(link.t.clone(), (s.now)()).await? else {
        return Err(Error::Bad(signin::BAD_RECOVERY));
    };
    if user.is_some_and(|u| u.id != account.id) {
        return Err(Error::Bad(
            "This link is for somebody else's account, and is still unused. \
             Send it to whoever it's for.",
        ));
    }
    let ways = s.db.ways(account.id).await?;
    Ok(pages::Recover {
        passkey: pages::MakePasskey::new(&s, For::Recovery(&link.t), &account.name, Some(&ways)),
        name: account.name,
    }
    .page())
}

/// What every configured app has declared. One that never has still appears,
/// under its own name.
pub async fn manifests(s: &Server) -> anyhow::Result<BTreeMap<String, Manifest>> {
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
    s.db.sign_out_everywhere(user.id, (s.now)()).await?;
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
    /// Not to ask anyone to sign in, but to send them back with an `error`.
    #[serde(default)]
    quiet: bool,
}

/// Where an app sends someone to sign in. They come back to `redirect_uri`
/// with a code the app trades for a session on the internal API, and with
/// `state`, by which the app knows it asked.
///
/// There is no consent page: every app here is ours, and an app learns names
/// and ids, theirs and their connections', never an email address.
async fn authorize(
    State(s): State<Server>,
    MaybeUser(user): MaybeUser,
    Query(q): Query<Authorize>,
    parts: Parts,
) -> Result<Response, Error> {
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
    let mut url = Url::parse(&q.redirect_uri).map_err(anyhow::Error::from)?;
    let Some(session) = session else {
        if q.quiet {
            url.query_pairs_mut()
                .append_pair("error", "signed_out")
                .append_pair("state", &q.state);
            // The app went by a hint that was wrong.
            return Ok(cookies::hint(&s, false, Redirect::to(url.as_str())));
        }
        return Ok(signin::login_then(&parts.uri.to_string()).into_response());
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
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);
    // Also for a session from before there was a hint.
    Ok(cookies::hint(&s, true, Redirect::to(url.as_str())))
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
    s.db.rename(user.id, name.check()?, (s.now)()).await?;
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
        passkey: pages::MakePasskey::new(&s, For::Invite(&link.t), &invite.name, None),
        name: invite.name,
        asks: pages::asks(&invite.by.name, &invite.offers, &manifests(&s).await?),
        from: invite.by.name,
        token: link.t,
    }
    .page())
}

/// What the forms that make a link say it should ask for: a select for each
/// app and way round, `me.<app>` being the role its maker would have and
/// `them.<app>` the other's, empty for none.
fn chosen(
    form: &BTreeMap<String, String>,
    manifests: &BTreeMap<String, Manifest>,
) -> Result<Vec<Offer>, Error> {
    let mut offers = Vec::new();
    for (name, role) in form.iter().filter(|(_, role)| !role.is_empty()) {
        let (app, give) = match name.split_once('.') {
            Some(("me", app)) => (app, false),
            Some(("them", app)) => (app, true),
            _ => continue,
        };
        if !manifests
            .get(app)
            .is_some_and(|m| m.roles.contains_key(role))
        {
            return Err(Error::Bad("One of those roles isn't there any more."));
        }
        offers.push(Offer {
            app: app.into(),
            role: role.clone(),
            give,
        });
    }
    Ok(offers)
}

async fn new_invite(State(s): State<Server>, Inviter(user): Inviter) -> Page {
    let kind = pages::Making::Invite { owner: user.owner };
    let last = s.db.last_offers(user.id).await?;
    Ok(pages::MakeLink::new(kind, &last, &manifests(&s).await?).page())
}

async fn new_link(State(s): State<Server>, User(user): User) -> Page {
    let last = s.db.last_offers(user.id).await?;
    Ok(pages::MakeLink::new(pages::Making::Link, &last, &manifests(&s).await?).page())
}

type Fields = BTreeMap<String, String>;

/// The link is shown once, on this page: only its hash is kept.
async fn create_invite(
    State(s): State<Server>,
    Inviter(user): Inviter,
    Form(mut form): Form<Fields>,
) -> Page {
    let name = form.remove("name").unwrap_or_default();
    let name = Name { name }.check()?;
    // Inviting is the owner's to hand out, and no further.
    let limit = match form.remove("limit") {
        Some(limit) if user.owner => check_limit(&limit)?,
        _ => 0,
    };
    let offers = chosen(&form, &manifests(&s).await?)?;
    let token = s
        .db
        .create_invite(user, name.clone(), limit, offers, (s.now)())
        .await?
        .ok_or(Error::Bad(
            "You've used all of your invites. Withdraw one that hasn't been used, or ask for more.",
        ))?;
    Ok(pages::NewLink {
        title: "Invite ready",
        message: format!("Here's your invite, {name}. It's only for you, and works for a week."),
        life: "7 days",
        another: Some("/invites/new"),
        text: format!(
            "Send this link to {name}. They'll use Google or a passkey to get an account."
        ),
        link: s.link("/invite", &token),
    }
    .page())
}

async fn withdraw_invite(
    State(s): State<Server>,
    Inviter(user): Inviter,
    Form(f): Form<Id>,
) -> Done {
    found(s.db.withdraw_invite(f.id, user, (s.now)()).await?)
}

/// Empty is none.
fn check_limit(limit: &str) -> Result<i64, Error> {
    match limit.trim() {
        "" => Ok(0),
        n => n
            .parse()
            .ok()
            .filter(|n| (0..=pages::MAX_INVITES).contains(n))
            .ok_or(Error::Bad("The number of invites is from 0 to 500.")),
    }
}

#[derive(Deserialize)]
struct Limit {
    id: String,
    limit: String,
}

async fn set_invite_limit(State(s): State<Server>, Owner(me): Owner, Form(f): Form<Limit>) -> Done {
    let limit = check_limit(&f.limit)?;
    found_account(
        s.db.set_invite_limit(f.id.clone(), limit, By::here(&me.id, (s.now)()))
            .await?,
        &f.id,
    )
}

async fn disable(State(s): State<Server>, Owner(me): Owner, Form(f): Form<Id>) -> Done {
    found_account(
        s.db.set_disabled(f.id.clone(), true, By::here(&me.id, (s.now)()))
            .await?,
        &f.id,
    )
}

async fn enable(State(s): State<Server>, Owner(me): Owner, Form(f): Form<Id>) -> Done {
    found_account(
        s.db.set_disabled(f.id.clone(), false, By::here(&me.id, (s.now)()))
            .await?,
        &f.id,
    )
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
    if !s
        .db
        .delete_account(account.id, By::here(&mine, (s.now)()))
        .await?
    {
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

/// Connects two people. It can ask for a few roles to start with; after that,
/// they ask for them and agree in each app, through the internal API.
async fn create_link(State(s): State<Server>, User(user): User, Form(form): Form<Fields>) -> Page {
    let offers = chosen(&form, &manifests(&s).await?)?;
    let token = s.db.create_link(user.id, offers, (s.now)()).await?;
    Ok(pages::NewLink {
        title: "Link ready",
        message: "Connect with me here. The link works once, for a week.".into(),
        life: "7 days",
        another: Some("/links/new"),
        text: "Send this to someone who has an account here. It connects the two of you. \
               Nothing is shared until they agree to it."
            .into(),
        link: s.link("/connect", &token),
    }
    .page())
}

const BAD_LINK: &str = "This link has been used, withdrawn or has expired. Ask for a new one.";

async fn show_connect(
    State(s): State<Server>,
    MaybeUser(user): MaybeUser,
    Query(link): Query<Link>,
    parts: Parts,
) -> Result<Response, Error> {
    let Some(user) = user else {
        return Ok(signin::login_then(&parts.uri.to_string()).into_response());
    };
    let Some((from, offers)) = s.db.link(link.t.clone(), (s.now)()).await? else {
        return Err(Error::Bad(BAD_LINK));
    };
    if from.id == user.id {
        return Err(Error::Bad(
            "This is your own link. Send it to the person you want to connect with.",
        ));
    }
    Ok(pages::Connect {
        asks: pages::asks(&from.name, &offers, &manifests(&s).await?),
        from: from.name,
        token: link.t,
    }
    .page()
    .into_response())
}

async fn accept_connect(State(s): State<Server>, User(user): User, Form(link): Form<Link>) -> Done {
    match s.db.accept_link(link.t, user.id, (s.now)()).await? {
        true => Ok(Redirect::to(AGREE)),
        false => Err(Error::Bad(BAD_LINK)),
    }
}

/// Where using a link ends: what it asked for, and anything else waiting, to
/// say yes or no to in one go. Left alone, it waits in the apps.
async fn show_agree(State(s): State<Server>, User(user): User) -> Result<Response, Error> {
    let waiting = s.db.waiting(user.id).await?;
    if waiting.is_empty() {
        return Ok(Redirect::to(HOME).into_response());
    }
    Ok(pages::Agree::new(waiting, &manifests(&s).await?)
        .page()
        .into_response())
}

/// `shown` is every request that was on the page and `yes` those left ticked,
/// so one that arrived since is not refused unseen.
async fn agree(
    State(s): State<Server>,
    User(user): User,
    Form(form): Form<Vec<(String, String)>>,
) -> Done {
    let ids = |field: &str| {
        let of = |(k, id): &(String, String)| (k == field).then(|| id.clone());
        form.iter().filter_map(of).collect::<Vec<_>>()
    };
    let yes: HashSet<String> = ids("yes").into_iter().collect();
    let answers = ids("shown")
        .into_iter()
        .map(|id| {
            let yes = yes.contains(&id);
            (id, yes)
        })
        .collect();
    s.db.answer(answers, By::here(&user.id, (s.now)())).await?;
    Ok(Redirect::to(HOME))
}

async fn withdraw_link(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    found(s.db.withdraw_link(f.id, user.id, (s.now)()).await?)
}

/// One person this account is connected with, and what they share.
async fn show_person(State(s): State<Server>, User(user): User, Query(q): Query<Id>) -> Page {
    let manifests = manifests(&s).await?;
    let overview = s.db.overview(user, (s.now)()).await?;
    pages::Person::new(&q.id, overview, &manifests)
        .map(|p| p.page())
        .ok_or(Error::NotFound)
}

async fn disconnect(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    found(s.db.disconnect(user.id, f.id, (s.now)()).await?)
}

async fn revoke_grant(State(s): State<Server>, User(user): User, Form(f): Form<Id>) -> Done {
    found(
        s.db.revoke_grant(f.id, By::here(&user.id, (s.now)()))
            .await?,
    )
}
