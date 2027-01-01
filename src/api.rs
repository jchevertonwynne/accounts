//! The internal API, for apps and the backup job.
//!
//! It listens on a port of its own, which cloudflared has no route to and the
//! NetworkPolicy admits only named pods to. Being let in is still not enough:
//! an app presents its own token on every call, and sees only its own
//! sessions, settings and grants.

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq as _;

use crate::Server;
use crate::apps::Manifest;
use crate::audit::By;
use crate::db::{Asked, Caller, Grant, Person, Shared};
use crate::notify;

/// The name of the app that is calling.
#[derive(Clone)]
struct Me(String);

pub fn router(server: &Server) -> Router {
    let apps = Router::new()
        .route("/v1/manifest", put(put_manifest))
        .route("/v1/token", post(token))
        .route("/v1/caller", post(caller))
        .route("/v1/allows", post(allows))
        .route("/v1/notify", post(notify_about))
        .route("/v1/owns", post(owns))
        .route("/v1/deleted", get(deleted))
        .route("/v1/sharing", post(sharing))
        .route("/v1/sharing/ask", post(ask))
        .route("/v1/sharing/seen", post(seen))
        .route("/v1/sharing/accept", post(accept))
        .route("/v1/sharing/end", post(end))
        .route("/v1/settings", put(put_settings))
        .route("/v1/sign-out", post(sign_out))
        .layer(DefaultBodyLimit::max(64 << 10))
        .layer(from_fn_with_state(server.clone(), authenticate));
    homelab::http::instrument(
        Router::new()
            .route("/backup.db", get(backup))
            .merge(apps)
            .with_state(server.clone()),
    )
}

enum Error {
    Refused(StatusCode, String),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for Error {
    fn from(err: anyhow::Error) -> Self {
        Error::Internal(err)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Error::Refused(status, msg) => (status, msg),
            Error::Internal(err) => {
                tracing::error!(error = format!("{err:#}"), "internal API");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
            }
        };
        (status, Json(json!({ "error": msg }))).into_response()
    }
}

/// No such session, or none this app may know of. 404, so that an app cannot
/// mistake it for its own token being refused, which is a 401.
fn no_session() -> Error {
    Error::Refused(StatusCode::NOT_FOUND, "no such session".into())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn authenticate(State(s): State<Server>, mut req: Request, next: Next) -> Response {
    let app = bearer(req.headers()).and_then(|t| s.apps.authenticate(t));
    let Some(app) = app else {
        tracing::warn!("refusing a call without a known app's token");
        return Error::Refused(StatusCode::UNAUTHORIZED, "not a known app".into()).into_response();
    };
    let me = Me(app.to_string());
    req.extensions_mut().insert(me);
    next.run(req).await
}

/// What an app calls when it starts, to say what it is.
async fn put_manifest(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(manifest): Json<Manifest>,
) -> Result<StatusCode, Error> {
    manifest
        .check()
        .map_err(|e| Error::Refused(StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")))?;
    s.db.put_manifest(app, manifest).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Code {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

/// Trades the code a browser came back with for a session, which the app
/// keeps in a cookie of its own.
async fn token(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(c): Json<Code>,
) -> Result<Json<Value>, Error> {
    let redeemed =
        s.db.redeem_code(app, c.code, c.redirect_uri, c.code_verifier, (s.now)())
            .await?;
    let Some((token, caller)) = redeemed else {
        return Err(Error::Refused(
            StatusCode::BAD_REQUEST,
            "that code is not valid".into(),
        ));
    };
    Ok(Json(json!({ "token": token, "caller": caller })))
}

#[derive(Deserialize)]
struct Session {
    token: String,
}

/// Who is behind a session: the account, its settings, and whose data it may
/// use. An app may keep the answer for a minute or so, which is then how long
/// a revoked coach still gets in.
async fn caller(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(session): Json<Session>,
) -> Result<Json<Caller>, Error> {
    let caller = s.db.caller(app, session.token, (s.now)()).await?;
    caller.map(Json).ok_or_else(no_session)
}

#[derive(Deserialize)]
struct Question {
    account: String,
    permission: String,
    owner: String,
}

/// Whether `account` may do `permission` to `owner`'s data, for something an
/// app does with nobody there, such as sending a coach a reminder.
async fn allows(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Question>,
) -> Result<Json<Value>, Error> {
    let allowed = s.db.allows(app, q.account, q.permission, q.owner).await?;
    Ok(Json(json!({ "allowed": allowed })))
}

#[derive(Deserialize)]
struct Notify {
    kind: String,
    about: String,
    title: String,
    body: String,
    path: String,
}

/// Tells people something about an account's data, with nobody there. The app
/// says whose and what, and not whom to tell, and hears nothing of who was.
async fn notify_about(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Notify>,
) -> Result<StatusCode, Error> {
    let refuse = |msg: &str| Error::Refused(StatusCode::UNPROCESSABLE_ENTITY, msg.into());
    if q.title.is_empty() || q.title.chars().count() > 120 || q.body.chars().count() > 300 {
        return Err(refuse(
            "a title is 1 to 120 characters, and a body up to 300",
        ));
    }
    let base = s.apps.get(&app).map(|a| a.url.clone());
    let base = base.ok_or_else(|| refuse("not a known app"))?;
    let url = base.join(&q.path).ok();
    let url = url.filter(|u| u.origin() == base.origin());
    let url = url.ok_or_else(|| refuse("path is not one in the app"))?;
    let audience = s.db.audience(app, q.kind, q.about).await?;
    let (name, to) = audience.ok_or_else(|| refuse("no such notice in the manifest"))?;
    let named = |text: String| text.replace("{name}", &name);
    let message = notify::Message {
        title: named(q.title),
        body: named(q.body),
        url: url.into(),
        urgent: false,
    };
    notify::send(&s, to, &message);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Addresses {
    token: String,
    emails: Vec<String>,
}

/// Which of these addresses, if any, is the one the person behind a session
/// signs in with, for an app that has something filed under addresses from
/// before it had accounts. Only for someone who is there, and only addresses
/// the app already holds: it is still never told one.
async fn owns(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Addresses>,
) -> Result<Json<Value>, Error> {
    let me = who(&s, &app, q.token).await?.account.id;
    let mine = s.db.account(me).await?.map(|a| a.email);
    // Someone who has only ever used a passkey has none, which is nobody's.
    let mine = mine.filter(|email| !email.is_empty());
    let normal = homelab::access::normalize_email;
    let same = |e: &String| mine.as_deref().is_some_and(|m| normal(m) == normal(e));
    let owned: Vec<_> = q.emails.into_iter().filter(same).collect();
    Ok(Json(json!({ "emails": owned })))
}

/// Every account that has been deleted, whose data an app must delete too. The
/// whole list every time, rather than what is new: an app that was down, or
/// has been restored from a backup, then puts itself right.
async fn deleted(State(s): State<Server>) -> Result<Json<Value>, Error> {
    Ok(Json(json!({ "accounts": s.db.deleted().await? })))
}

/// Everything an app needs to let someone share what they have in it: these
/// four take the session, not an account id, so that an app can only ask,
/// agree or refuse for someone who is there.
#[derive(Serialize)]
struct Sharing {
    /// What the app declared, to choose from.
    roles: Vec<RoleLabel>,
    /// Who they could ask.
    people: Vec<Person>,
    sharing: Vec<Shared>,
}

#[derive(Serialize)]
struct RoleLabel {
    role: String,
    label: String,
}

async fn sharing(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(session): Json<Session>,
) -> Result<Json<Sharing>, Error> {
    let caller = who(&s, &app, session.token).await?;
    let manifest = s.db.manifest(app.clone()).await?.unwrap_or_default();
    Ok(Json(Sharing {
        roles: manifest
            .roles
            .into_iter()
            .map(|(role, r)| RoleLabel {
                role,
                label: r.label,
            })
            .collect(),
        people: caller.people,
        sharing: s.db.sharing(app, caller.account.id).await?,
    }))
}

async fn who(s: &Server, app: &str, token: String) -> Result<Caller, Error> {
    let caller = s.db.caller(app.to_string(), token, (s.now)()).await?;
    caller.ok_or_else(no_session)
}

#[derive(Deserialize)]
struct Ask {
    token: String,
    /// The other person.
    account: String,
    role: String,
    /// True for them to have the role over the caller's data, false for the
    /// caller to have it over theirs.
    give: bool,
}

/// Nothing is shared until the other one agrees.
async fn ask(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Ask>,
) -> Result<StatusCode, Error> {
    let me = who(&s, &app, q.token).await?.account.id;
    let manifest = s.db.manifest(app.clone()).await?.unwrap_or_default();
    let refuse = |msg: &str| Error::Refused(StatusCode::UNPROCESSABLE_ENTITY, msg.into());
    if !manifest.roles.contains_key(&q.role) {
        return Err(refuse("that isn't a role here"));
    }
    let (subject, grantee) = match q.give {
        true => (me.clone(), q.account),
        false => (q.account, me.clone()),
    };
    let by = By::within(&app, &me, (s.now)());
    let grant = Grant {
        id: String::new(),
        app,
        role: q.role,
        subject,
        grantee,
    };
    match s.db.ask(grant, by).await? {
        Asked::Sent => Ok(StatusCode::NO_CONTENT),
        Asked::Strangers => Err(refuse("you aren't connected with them")),
        Asked::Already => Err(Error::Refused(
            StatusCode::CONFLICT,
            "that is shared or asked for already".into(),
        )),
    }
}

#[derive(Deserialize)]
struct Line {
    token: String,
    /// Of an entry in `sharing`.
    id: String,
}

/// It may have been withdrawn since the page was loaded. Not a 404, which is
/// for the session.
fn changed(done: bool) -> Result<StatusCode, Error> {
    match done {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(Error::Refused(
            StatusCode::CONFLICT,
            "that has changed since".into(),
        )),
    }
}

async fn accept(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Line>,
) -> Result<StatusCode, Error> {
    let me = who(&s, &app, q.token).await?.account.id;
    let by = By::within(&app, &me, (s.now)());
    changed(s.db.accept(app, q.id, by).await?)
}

async fn seen(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Line>,
) -> Result<StatusCode, Error> {
    let me = who(&s, &app, q.token).await?.account.id;
    changed(s.db.seen(app, q.id, me).await?)
}

async fn end(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(q): Json<Line>,
) -> Result<StatusCode, Error> {
    let me = who(&s, &app, q.token).await?.account.id;
    let by = By::within(&app, &me, (s.now)());
    changed(s.db.end_sharing(app, q.id, by).await?)
}

#[derive(Deserialize)]
struct Settings {
    token: String,
    settings: Map<String, Value>,
}

/// Replaces an account's settings for the app. It takes the session rather
/// than an account id, so an app can only write for someone who is there.
async fn put_settings(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(body): Json<Settings>,
) -> Result<StatusCode, Error> {
    let manifest = s.db.manifest(app.clone()).await?.unwrap_or_default();
    manifest
        .check_settings(&body.settings)
        .map_err(|e| Error::Refused(StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")))?;
    if !s
        .db
        .put_settings(app, body.token, body.settings, (s.now)())
        .await?
    {
        return Err(no_session());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Ends the app's session. The person stays signed in here and elsewhere.
async fn sign_out(
    State(s): State<Server>,
    Extension(Me(app)): Extension<Me>,
    Json(session): Json<Session>,
) -> Result<StatusCode, Error> {
    s.db.end_app_session(app, session.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// For the hourly backup job, which has a token of its own. With none
/// configured nobody gets in.
async fn backup(State(s): State<Server>, headers: HeaderMap) -> Result<Response, Error> {
    let known = !s.backup_token.is_empty()
        && bearer(&headers)
            .is_some_and(|t| bool::from(t.as_bytes().ct_eq(s.backup_token.as_bytes())));
    if !known {
        tracing::warn!("refusing a backup without the backup token");
        return Err(Error::Refused(
            StatusCode::UNAUTHORIZED,
            "not the backup job".into(),
        ));
    }
    let bytes = s.db.backup().await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/vnd.sqlite3"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}
