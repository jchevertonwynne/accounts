//! The whole service, driven as browsers, apps and Google drive it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use url::Url;

use crate::apps::Registry;
use crate::db::{Db, LINK_LIFE, RECOVERY_LIFE, SESSION_LIFE};
use crate::google::{Google, Identity};
use crate::passkey::Passkeys;
use crate::passkey::fake::{Fields, Phone};
use crate::{Login, Server, api, notify, secret, web};

const SITE: &str = "https://accounts.test";
const CALLBACK: &str = "https://weight.test/callback";
const VERIFIER: &str = "a-verifier-the-app-made-up";

struct World {
    server: Server,
    now: Arc<AtomicI64>,
    _dir: tempfile::TempDir,
}

async fn world() -> World {
    world_with(Login::Dev).await
}

async fn world_with(login: Login) -> World {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path().join("accounts.db")).unwrap();
    db.seed_owner("owner@x.com", 0).await.unwrap();
    let app = |host: &str, token: &str| {
        json!({
            "url": format!("https://{host}.test/"),
            "redirect_uris": [format!("https://{host}.test/callback")],
            "token_sha256": secret::hash(token),
        })
    };
    let apps = json!({"weight": app("weight", "weight-token"), "warmups": app("warmups", "warmups-token")});
    let now = Arc::new(AtomicI64::new(1_000_000));
    let clock = Arc::clone(&now);
    let world = World {
        server: Server {
            db,
            now: Arc::new(move || clock.load(Ordering::Relaxed)),
            apps: Arc::new(Registry::parse(&apps.to_string()).unwrap()),
            login: Arc::new(login),
            passkeys: Arc::new(Passkeys::new(&SITE.parse().unwrap())),
            push: notify::Push::new(&homelab::push::Sender::new_key(), SITE).unwrap(),
            public_url: Arc::new(SITE.parse().unwrap()),
            backup_token: "backup-token".into(),
        },
        now,
        _dir: dir,
    };
    let manifest = json!({
        "label": "Weight tracker",
        "roles": {"coach": {"label": "Coach (read only)", "can": ["entries:read"]}, "viewer": {"label": "Viewer", "can": ["goals:read"]}},
        "notices": {
            "quiet": {"label": "A client has gone quiet", "needs": "entries:read"},
            "self": {"label": "You have gone quiet"},
        },
        "settings": {"unit": {"type": "string", "enum": ["kg", "lb"], "default": "kg"}},
    });
    let (status, _) = world
        .api("weight-token", "PUT", "/v1/manifest", manifest)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    world
}

struct Reply {
    status: StatusCode,
    location: String,
    body: String,
}

impl World {
    fn advance(&self, seconds: i64) {
        self.now.fetch_add(seconds, Ordering::Relaxed);
    }

    async fn api(&self, token: &str, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = api::router(&self.server).oneshot(req).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn caller(&self, session: &str) -> (StatusCode, Value) {
        self.api(
            "weight-token",
            "POST",
            "/v1/caller",
            json!({"token": session}),
        )
        .await
    }

    /// What someone signed in to the weight app sees of sharing there.
    async fn sharing(&self, session: &str) -> Vec<Value> {
        let body = json!({"token": session});
        let (status, v) = self.api("weight-token", "POST", "/v1/sharing", body).await;
        assert_eq!(status, StatusCode::OK);
        v["sharing"].as_array().unwrap().clone()
    }

    async fn ask(&self, session: &str, id: &Value, role: &str, give: bool) -> StatusCode {
        let body = json!({"token": session, "account": id, "role": role, "give": give});
        self.api("weight-token", "POST", "/v1/sharing/ask", body)
            .await
            .0
    }

    /// Accepts or ends one line of `sharing`.
    async fn answer(&self, session: &str, how: &str, id: &Value) -> StatusCode {
        let body = json!({"token": session, "id": id});
        let path = format!("/v1/sharing/{how}");
        self.api("weight-token", "POST", &path, body).await.0
    }

    /// Signs `email` in, with an invite from the owner if they need one.
    async fn browser(&self, email: &str) -> Browser<'_> {
        let mut browser = Browser::new(self);
        let mut invite = String::new();
        if email != "owner@x.com" {
            let mut owner = Browser::new(self);
            owner.dev_login("owner@x.com", "").await;
            invite = owner
                .new_link("/invites", &[("name", email.split('@').next().unwrap())])
                .await;
        }
        let res = browser.dev_login(email, &invite).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
        browser
    }
}

struct Browser<'a> {
    world: &'a World,
    cookies: BTreeMap<String, String>,
}

impl<'a> Browser<'a> {
    fn new(world: &'a World) -> Self {
        Browser {
            world,
            cookies: BTreeMap::new(),
        }
    }

    async fn send(&mut self, mut req: Request) -> Reply {
        let cookies: Vec<_> = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        req.headers_mut()
            .insert(header::COOKIE, cookies.join("; ").parse().unwrap());
        let res = web::router(&self.world.server).oneshot(req).await.unwrap();
        for cookie in res.headers().get_all(header::SET_COOKIE) {
            let cookie = cookie.to_str().unwrap();
            assert!(
                cookie.starts_with("__Host-") && cookie.contains("; Secure"),
                "{cookie}"
            );
            assert!(cookie.contains("; HttpOnly; SameSite=Lax"), "{cookie}");
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            self.cookies.insert(name.into(), value.into());
        }
        Reply {
            status: res.status(),
            location: res
                .headers()
                .get(header::LOCATION)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default(),
            body: String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap(),
        }
    }

    async fn get(&mut self, uri: &str) -> Reply {
        let uri = uri.strip_prefix(SITE).unwrap_or(uri);
        self.send(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
    }

    async fn post(&mut self, uri: &str, form: &[(&str, &str)]) -> Reply {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::ORIGIN, SITE)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        self.send(req).await
    }

    async fn dev_login(&mut self, email: &str, invite: &str) -> Reply {
        self.post(
            "/dev/login",
            &[("email", email), ("next", ""), ("invite", invite)],
        )
        .await
    }

    /// Submits a form that answers with a link, and returns its secret.
    async fn new_link(&mut self, uri: &str, form: &[(&str, &str)]) -> String {
        let res = self.post(uri, form).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        let (_, rest) = res.body.split_once("?t=").expect("no link");
        rest.split('<').next().unwrap().to_string()
    }

    /// The challenge a page has for the button whose form posts to `action`.
    async fn challenge(&mut self, page: &str, action: &str) -> String {
        let page = self.get(page).await.body;
        let (_, form) = page.split_once(&format!("action=\"{action}\"")).unwrap();
        let (_, rest) = form.split_once("data-challenge=\"").unwrap();
        rest.split('"').next().unwrap().to_string()
    }

    async fn submit(&mut self, action: &str, extra: (&str, &str), fields: Fields) -> Reply {
        let mut form: Vec<_> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        form.push(extra);
        self.post(action, &form).await
    }

    /// Uses a link, or the account page if it is "", to make a passkey.
    async fn make_passkey(&mut self, page: &str, action: &str, t: &str, phone: &Phone) -> Reply {
        let page = match t {
            "" => page.to_string(),
            _ => format!("{page}?t={t}"),
        };
        let challenge = self.challenge(&page, action).await;
        self.submit(action, ("t", t), phone.make(&challenge)).await
    }

    async fn use_passkey(&mut self, next: &str, phone: &Phone) -> Reply {
        let challenge = self.challenge("/login", "/passkeys/sign-in").await;
        let signed = phone.sign(&challenge);
        self.submit("/passkeys/sign-in", ("next", next), signed)
            .await
    }

    /// The id in the first form on the account page that posts to `action`.
    async fn id_for(&mut self, action: &str) -> Option<String> {
        let page = self.get("/").await.body;
        let (_, form) = page.split_once(&format!("action=\"{action}\""))?;
        let (_, id) = form.split_once("name=\"id\" value=\"")?;
        Some(id.split('"').next()?.to_string())
    }

    /// Connects two people, with a link.
    async fn connect(&mut self, other: &mut Browser<'_>) {
        let link = self.new_link("/links", &[]).await;
        let res = other.post("/connect", &[("t", &link)]).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER);
    }

    /// Follows an app's sign-in as far as the code.
    async fn code(&mut self) -> String {
        let res = self.get(&authorize(CALLBACK)).await;
        let url = Url::parse(&res.location).unwrap();
        assert!(res.location.starts_with(CALLBACK), "{}", res.location);
        let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["state"], "app state&");
        query["code"].clone()
    }

    /// Signs in to the weight app and returns the session it would hold.
    async fn app_session(&mut self) -> String {
        let code = self.code().await;
        let (status, body) = redeem(self.world, "weight-token", &code, VERIFIER).await;
        assert_eq!(status, StatusCode::OK);
        body["token"].as_str().unwrap().to_string()
    }
}

fn authorize(redirect_uri: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("app", "weight")
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("state", "app state&")
        .append_pair("code_challenge", &secret::challenge(VERIFIER))
        .finish();
    format!("/authorize?{query}")
}

async fn redeem(w: &World, token: &str, code: &str, verifier: &str) -> (StatusCode, Value) {
    let body = json!({"code": code, "code_verifier": verifier, "redirect_uri": CALLBACK});
    w.api(token, "POST", "/v1/token", body).await
}

#[tokio::test]
async fn an_invite_makes_one_account() {
    let w = world().await;
    let mut stranger = Browser::new(&w);
    assert_eq!(
        stranger.dev_login("sam@x.com", "").await.status,
        StatusCode::FORBIDDEN
    );

    let mut owner = w.browser("owner@x.com").await;
    let invite = owner.new_link("/invites", &[("name", "Sam")]).await;
    // Neither a link preview nor the owner trying it out uses it up.
    let page = stranger.get(&format!("/invite?t={invite}")).await;
    assert!(page.body.contains("Hi Sam"));
    assert_eq!(
        owner.dev_login("owner@x.com", &invite).await.status,
        StatusCode::SEE_OTHER
    );

    assert_eq!(
        stranger.dev_login("sam@x.com", &invite).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(stranger.get("/").await.body.contains("Hi Sam"));
    assert_eq!(
        Browser::new(&w)
            .dev_login("alex@x.com", &invite)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    let expired = owner.new_link("/invites", &[("name", "Alex")]).await;
    w.advance(LINK_LIFE);
    let mut alex = Browser::new(&w);
    assert_eq!(
        alex.dev_login("alex@x.com", &expired).await.status,
        StatusCode::BAD_REQUEST
    );

    let withdrawn = owner.new_link("/invites", &[("name", "Alex")]).await;
    let id = owner.id_for("/invites/withdraw").await.unwrap();
    owner.post("/invites/withdraw", &[("id", &id)]).await;
    assert_eq!(
        alex.dev_login("alex@x.com", &withdrawn).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn only_the_owner_manages_people() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    let mut owner = w.browser("owner@x.com").await;
    assert!(!sam.get("/").await.body.contains("owner@x.com"));
    let id = owner.id_for("/accounts/disable").await.unwrap();
    for (uri, form) in [
        ("/invites", ("name", "Friend")),
        ("/invites/withdraw", ("id", &*id)),
        ("/accounts/disable", ("id", &*id)),
        ("/accounts/enable", ("id", &*id)),
    ] {
        assert_eq!(
            sam.post(uri, &[form]).await.status,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
        let status = Browser::new(&w).post(uri, &[form]).await.status;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }

    let more = [("id", &*id), ("limit", "9")];
    let status = sam.post("/accounts/invites", &more).await.status;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Disabling ends the sessions apps hold, too.
    let session = sam.app_session().await;
    owner.post("/accounts/disable", &[("id", &id)]).await;
    assert_eq!(w.caller(&session).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        sam.dev_login("sam@x.com", "").await.status,
        StatusCode::FORBIDDEN
    );
    owner.post("/accounts/enable", &[("id", &id)]).await;
    assert_eq!(
        sam.dev_login("sam@x.com", "").await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn an_app_signs_someone_in() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    let session = sam.app_session().await;
    let (_, me) = w.caller(&session).await;
    assert_eq!(me["account"]["name"], "sam");
    assert_eq!(me["owner"], false);
    assert_eq!(me["settings"], json!({"unit": "kg"}));
    assert_eq!(me["access"], json!([]));
    assert!(
        !me.to_string().contains("sam@x.com"),
        "apps are not told the address"
    );

    // Another app cannot use it, and nor does it work as a browser's.
    let stolen = json!({"token": session});
    let (status, _) = w.api("warmups-token", "POST", "/v1/caller", stolen).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut forged = Browser::new(&w);
    forged
        .cookies
        .insert("__Host-session".into(), session.clone());
    assert!(forged.get("/").await.body.contains("Sign in with Google"));
    // Nor a browser's as an app's.
    let (status, _) = w.caller(&sam.cookies["__Host-session"]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Signing out here signs out of the apps.
    sam.post("/logout", &[]).await;
    assert_eq!(w.caller(&session).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_signed_out_visitor_is_brought_back_to_the_app() {
    let w = world().await;
    w.browser("sam@x.com").await;
    let mut sam = Browser::new(&w);
    let res = sam.get(&authorize(CALLBACK)).await;
    assert!(
        res.location.starts_with("/login?next=%2Fauthorize"),
        "{}",
        res.location
    );
    let next = Url::parse(SITE).unwrap().join(&res.location).unwrap();
    let next = next.query_pairs().next().unwrap().1.into_owned();
    let form = [("email", "sam@x.com"), ("next", &*next), ("invite", "")];
    assert_eq!(
        sam.post("/dev/login", &form).await.location,
        authorize(CALLBACK)
    );
    sam.code().await;
}

#[tokio::test]
async fn sessions_expire_together() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    w.advance(SESSION_LIFE - 1);
    let session = sam.app_session().await;
    assert_eq!(w.caller(&session).await.0, StatusCode::OK);
    w.advance(1);
    assert_eq!(w.caller(&session).await.0, StatusCode::NOT_FOUND);
    assert!(sam.get("/").await.body.contains("Sign in with Google"));
}

#[tokio::test]
async fn a_code_works_once_for_the_app_that_asked() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    let bad = StatusCode::BAD_REQUEST;

    let code = sam.code().await;
    assert_eq!(
        redeem(&w, "weight-token", &code, VERIFIER).await.0,
        StatusCode::OK
    );
    assert_eq!(redeem(&w, "weight-token", &code, VERIFIER).await.0, bad);

    // A failed try spends it as well.
    let code = sam.code().await;
    assert_eq!(redeem(&w, "weight-token", &code, "wrong").await.0, bad);
    assert_eq!(redeem(&w, "weight-token", &code, VERIFIER).await.0, bad);

    let code = sam.code().await;
    assert_eq!(redeem(&w, "warmups-token", &code, VERIFIER).await.0, bad);

    let code = sam.code().await;
    w.advance(60);
    assert_eq!(redeem(&w, "weight-token", &code, VERIFIER).await.0, bad);

    // A return address nobody registered is never followed.
    for uri in [
        "https://evil.test/",
        "https://weight.test/callback/../x",
        "",
    ] {
        let res = sam.get(&authorize(uri)).await;
        assert_eq!((res.status, res.location.as_str()), (bad, ""), "{uri}");
    }
}

#[tokio::test]
async fn sharing_opens_one_persons_data_until_it_is_revoked() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    let mut coach = w.browser("coach@x.com").await;
    let mut other = w.browser("other@x.com").await;
    let (sam_app, coach_app) = (sam.app_session().await, coach.app_session().await);
    let sam_id = w.caller(&sam_app).await.1["account"]["id"].clone();

    let other_app = other.app_session().await;
    let sam_ = sam_id.as_str().unwrap().to_string();
    let coach_id = w.caller(&coach_app).await.1["account"]["id"].clone();
    let coach_ = coach_id.as_str().unwrap();
    let (yes, no) = (StatusCode::NO_CONTENT, StatusCode::UNPROCESSABLE_ENTITY);
    let gone = StatusCode::CONFLICT;

    // Strangers cannot ask each other for anything, or see each other's page.
    assert_eq!(w.ask(&coach_app, &sam_id, "coach", false).await, no);
    let page = format!("/person?id={sam_}");
    assert_eq!(coach.get(&page).await.status, StatusCode::NOT_FOUND);

    let link = sam.new_link("/links", &[]).await;
    let bad = StatusCode::BAD_REQUEST;
    assert_eq!(sam.post("/connect", &[("t", &link)]).await.status, bad);
    let offer = coach.get(&format!("/connect?t={link}")).await.body;
    assert!(offer.contains("Connect with sam?"));
    assert_eq!(coach.get(&page).await.status, StatusCode::NOT_FOUND);
    coach.post("/connect", &[("t", &link)]).await;
    assert_eq!(other.post("/connect", &[("t", &link)]).await.status, bad);
    assert_eq!(coach.get(&page).await.status, StatusCode::OK);
    let people = w.caller(&coach_app).await.1["people"].to_string();
    assert!(people.contains("\"sam\"") && people.contains("\"owner\""));
    assert!(!people.contains("other") && !people.contains('@'));
    assert_eq!(w.caller(&coach_app).await.1["access"], json!([]));

    // Asking is not having, and the one who asked cannot answer.
    assert_eq!(w.ask(&coach_app, &sam_id, "coach", false).await, yes);
    let mine = w.sharing(&coach_app).await.remove(0);
    assert_eq!(
        (&mine["state"], &mine["give"]),
        (&json!("asked"), &json!(false))
    );
    let theirs = w.sharing(&sam_app).await.remove(0);
    assert_eq!(
        (&theirs["state"], &theirs["give"]),
        (&json!("asking"), &json!(true))
    );
    assert_eq!(theirs["person"]["name"], "coach");
    let first = &theirs["id"];
    for session in [&coach_app, &other_app] {
        assert_eq!(w.answer(session, "accept", first).await, gone);
    }
    assert_eq!(w.answer(&other_app, "end", first).await, gone);
    let elsewhere = json!({"token": sam_app, "id": first});
    let (status, _) = w
        .api("warmups-token", "POST", "/v1/sharing/accept", elsewhere)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another app's session");
    assert_eq!(w.caller(&coach_app).await.1["access"], json!([]));
    // Nobody asks for what is already waiting, whichever of them asked.
    assert_eq!(w.ask(&coach_app, &sam_id, "coach", false).await, gone);
    assert_eq!(w.ask(&sam_app, &coach_id, "coach", true).await, gone);
    assert_eq!(&w.sharing(&sam_app).await[0]["id"], first);
    // Asking for something else takes the first one back.
    assert_eq!(w.ask(&coach_app, &sam_id, "viewer", false).await, yes);
    assert_eq!(w.answer(&sam_app, "accept", first).await, gone);
    // No, and then the other way round: sam asks, coach agrees.
    let second = w.sharing(&sam_app).await.remove(0);
    assert_eq!(w.answer(&sam_app, "end", &second["id"]).await, yes);
    assert_eq!(w.sharing(&coach_app).await, [] as [Value; 0]);
    w.ask(&sam_app, &coach_id, "coach", true).await;
    let third = w.sharing(&coach_app).await.remove(0);
    assert_eq!(w.answer(&coach_app, "accept", &third["id"]).await, yes);
    assert_eq!(w.sharing(&sam_app).await[0]["state"], "on");
    // Nor for what they have.
    assert_eq!(w.ask(&sam_app, &coach_id, "coach", true).await, gone);
    assert_eq!(w.ask(&coach_app, &sam_id, "coach", false).await, gone);
    assert_eq!(w.sharing(&sam_app).await.len(), 1);
    let page = sam.get("/").await.body;
    assert!(page.contains("Weight tracker: your Coach (read only)"));

    let granted = json!([{"account": {"id": sam_id, "name": "sam"}, "role": "coach", "can": ["entries:read"]}]);
    assert_eq!(w.caller(&coach_app).await.1["access"], granted);
    // One way only, and in that app only.
    assert_eq!(w.caller(&sam_app).await.1["access"], json!([]));

    // The same, asked with nobody there.
    let allows = async |token: &str, account: &Value, permission: &str, owner: &Value| {
        let q = json!({"account": account, "permission": permission, "owner": owner});
        w.api(token, "POST", "/v1/allows", q).await.1["allowed"]
            .as_bool()
            .unwrap()
    };
    assert!(allows("weight-token", &coach_id, "entries:read", &sam_id).await);
    assert!(allows("weight-token", &sam_id, "anything", &sam_id).await);
    assert!(!allows("weight-token", &coach_id, "entries:write", &sam_id).await);
    assert!(!allows("weight-token", &sam_id, "entries:read", &coach_id).await);
    assert!(!allows("warmups-token", &coach_id, "entries:read", &sam_id).await);
    assert!(!allows("weight-token", &json!("x"), "entries:read", &json!("x")).await);

    // A role the app stops declaring opens nothing.
    let without = json!({"label": "Weight tracker"});
    w.api("weight-token", "PUT", "/v1/manifest", without).await;
    assert_eq!(w.caller(&coach_app).await.1["access"], json!([]));
    let with =
        json!({"label": "W", "roles": {"coach": {"label": "Coach", "can": ["entries:read"]}}});
    w.api("weight-token", "PUT", "/v1/manifest", with).await;

    let on = async |browser: &mut Browser<'_>, id: &str| {
        let page = browser.get(&format!("/person?id={id}")).await.body;
        let (_, form) = page.split_once("action=\"/grants/revoke\"").unwrap();
        let (_, id) = form.split_once("name=\"id\" value=\"").unwrap();
        id.split('"').next().unwrap().to_string()
    };
    let id = on(&mut sam, coach_).await;
    assert_eq!(
        other.post("/grants/revoke", &[("id", &id)]).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        w.caller(&coach_app).await.1["access"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(on(&mut coach, &sam_).await, id, "the coach can leave");
    sam.post("/grants/revoke", &[("id", &id)]).await;
    assert!(!allows("weight-token", &coach_id, "entries:read", &sam_id).await);
    assert_eq!(w.caller(&coach_app).await.1["access"], json!([]));

    assert_eq!(w.ask(&sam_app, &coach_id, "admin", true).await, no);

    // Disconnecting ends all of it, from either side.
    w.ask(&sam_app, &coach_id, "coach", true).await;
    let id = w.sharing(&coach_app).await.remove(0)["id"].clone();
    w.answer(&coach_app, "accept", &id).await;
    w.ask(&sam_app, &coach_id, "coach", false).await;
    assert_eq!(w.sharing(&sam_app).await.len(), 2);
    coach.post("/person/disconnect", &[("id", &sam_)]).await;
    let me = w.caller(&coach_app).await.1;
    assert_eq!(me["access"], json!([]));
    assert!(!me["people"].to_string().contains("sam"));
    assert_eq!(w.sharing(&coach_app).await, [] as [Value; 0]);
    assert_eq!(w.ask(&sam_app, &coach_id, "coach", true).await, no);
}

#[tokio::test]
async fn an_app_can_check_an_address_it_already_has() {
    let w = world().await;
    let session = w.browser("sam@x.com").await.app_session().await;
    let ask = async |token: &str, emails: Value| {
        let body = json!({"token": token, "emails": emails});
        w.api("weight-token", "POST", "/v1/owns", body).await
    };
    let (_, reply) = ask(&session, json!(["owner@x.com", "Sam@X.com ", ""])).await;
    assert_eq!(reply, json!({"emails": ["Sam@X.com "]}));
    // Another's is not told apart from nobody's, and no address is given out.
    let (_, reply) = ask(&session, json!(["owner@x.com", "who@x.com"])).await;
    assert_eq!(reply, json!({"emails": []}));
    let (status, _) = ask("nobody", json!(["sam@x.com"])).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_kept_stylesheet_is_checked_before_it_is_used() {
    let w = world().await;
    for file in ["/style.css", "/copy.js"] {
        let ask = async |held: &str| {
            let req = Request::builder()
                .uri(file)
                .header(header::IF_NONE_MATCH, held)
                .body(Body::empty())
                .unwrap();
            web::router(&w.server).oneshot(req).await.unwrap()
        };
        let res = ask("\"old\"").await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-cache");
        let tag = res.headers()[header::ETAG].to_str().unwrap().to_string();
        assert_eq!(ask(&tag).await.status(), StatusCode::NOT_MODIFIED);
    }
}

#[tokio::test]
async fn a_coach_can_be_let_to_invite() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut coach = w.browser("coach@x.com").await;
    let missing = StatusCode::NOT_FOUND;
    assert_eq!(coach.get("/invites/new").await.status, missing);
    let id = owner.id_for("/accounts/invites").await.unwrap();
    owner
        .post("/accounts/invites", &[("id", &*id), ("limit", "5")])
        .await;

    // With roles, and not the right to invite, which is not theirs to give.
    let form = coach.get("/invites/new").await.body;
    assert!(form.contains("me.weight") && !form.contains("limit"));
    let ask = [("name", "Sam"), ("me.weight", "coach"), ("limit", "5")];
    let link = coach.new_link("/invites", &ask).await;
    let mut sam = Browser::new(&w);
    let page = sam.get(&format!("/invite?t={link}")).await.body;
    assert!(page.contains("coach would be your Coach"));
    sam.dev_login("sam@x.com", &link).await;
    assert_eq!(sam.get("/invites/new").await.status, missing);
    let (ids, _) = waiting(&mut sam).await;
    sam.post("/agree", &[("shown", &ids[0]), ("yes", &ids[0])])
        .await;
    let coach_app = coach.app_session().await;
    let me = w.caller(&coach_app).await.1;
    assert_eq!(me["access"][0]["account"]["name"], "Sam");
    // Connected with who invited them, and nobody else.
    let theirs = w.caller(&sam.app_session().await).await.1;
    assert_eq!(theirs["people"].as_array().unwrap().len(), 1);
    assert_eq!(theirs["people"][0]["name"], "coach");
    // The owner sees where they came from; the coach sees no such list.
    let all = owner.get("/").await.body;
    let (_, group) = all.split_once("1 person coach invited").unwrap();
    assert!(group.contains("sam@x.com"));
    // Someone Sam brings in is here through the coach too.
    let sam_id = w.caller(&sam.app_session().await).await.1["account"]["id"].clone();
    let form = [("id", sam_id.as_str().unwrap()), ("limit", "1")];
    owner.post("/accounts/invites", &form).await;
    let link = sam.new_link("/invites", &[("name", "Lee")]).await;
    Browser::new(&w).dev_login("lee@x.com", &link).await;
    let all = owner.get("/").await.body;
    let (_, group) = all.split_once("2 people coach invited").unwrap();
    assert!(group.contains("lee@x.com, invited by Sam"));
    assert_eq!(all.matches("lee@x.com").count(), 1);
    assert!(!coach.get("/").await.body.contains("sam@x.com"));

    // Each sees and withdraws their own invites; the owner, anybody's.
    owner
        .new_link("/invites", &[("name", "Ownersfriend")])
        .await;
    let page = coach.get("/").await.body;
    assert!(!page.contains("Ownersfriend"));
    let id_ = owner.id_for("/invites/withdraw").await.unwrap();
    let form = [("id", &*id_)];
    assert_eq!(coach.post("/invites/withdraw", &form).await.status, missing);
    owner.post("/invites/withdraw", &form).await;
    coach.new_link("/invites", &[("name", "Kim")]).await;
    assert!(owner.get("/").await.body.contains("from coach, unused"));
    let id_ = owner.id_for("/invites/withdraw").await.unwrap();
    let status = owner
        .post("/invites/withdraw", &[("id", &id_)])
        .await
        .status;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // An invite is worth nothing while its sender is disabled, or once they
    // may not invite. Those already here stay.
    let bad = StatusCode::BAD_REQUEST;
    let link = coach.new_link("/invites", &[("name", "Kim")]).await;
    let mut kim = Browser::new(&w);
    owner.post("/accounts/disable", &[("id", &id)]).await;
    assert_eq!(kim.dev_login("kim@x.com", &link).await.status, bad);
    owner.post("/accounts/enable", &[("id", &id)]).await;
    let page = kim.get(&format!("/invite?t={link}")).await;
    assert_eq!(page.status, StatusCode::OK);
    owner
        .post("/accounts/invites", &[("id", &*id), ("limit", "0")])
        .await;
    assert_eq!(kim.dev_login("kim@x.com", &link).await.status, bad);
    coach.dev_login("coach@x.com", "").await;
    assert_eq!(coach.get("/invites/new").await.status, missing);
    assert_eq!(sam.get("/").await.status, StatusCode::OK);

    // Or from the start, by an invite of the owner's.
    let form = [("name", "Jo"), ("limit", "1")];
    let link = owner.new_link("/invites", &form).await;
    let mut jo = Browser::new(&w);
    jo.dev_login("jo@x.com", &link).await;
    assert_eq!(jo.get("/invites/new").await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_coach_can_only_invite_so_many() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut coach = w.browser("coach@x.com").await;
    let id = owner.id_for("/accounts/invites").await.unwrap();
    let bad = StatusCode::BAD_REQUEST;
    for n in ["-1", "501", "two"] {
        let form = [("id", &*id), ("limit", n)];
        assert_eq!(owner.post("/accounts/invites", &form).await.status, bad);
    }
    let two = [("id", &*id), ("limit", "2")];
    owner.post("/accounts/invites", &two).await;

    // One who has joined and one still to: both count.
    let link = coach.new_link("/invites", &[("name", "Sam")]).await;
    let mut sam = Browser::new(&w);
    sam.dev_login("sam@x.com", &link).await;
    assert!(coach.get("/").await.body.contains("1 of 2 invites left"));
    let kim = coach.new_link("/invites", &[("name", "Kim")]).await;
    let more = [("name", "Jo")];
    assert_eq!(coach.post("/invites", &more).await.status, bad);
    let page = coach.get("/").await.body;
    assert!(page.contains("used all 2 of your invites") && !page.contains("/invites/new"));
    assert!(owner.get("/").await.body.contains("2 of 2 invites used"));
    // The owner's own invites are not limited.
    for name in ["A", "B", "C"] {
        owner.new_link("/invites", &[("name", name)]).await;
    }

    // Withdrawing one gives it back, and so does its running out.
    let unused = coach.id_for("/invites/withdraw").await.unwrap();
    coach.post("/invites/withdraw", &[("id", &unused)]).await;
    let mut late = Browser::new(&w);
    assert_eq!(late.dev_login("kim@x.com", &kim).await.status, bad);
    coach.new_link("/invites", &more).await;
    w.advance(LINK_LIFE);
    let kim = coach.new_link("/invites", &[("name", "Kim")]).await;

    // Fewer than are here: they stay, and what is unused goes.
    let one = [("id", &*id), ("limit", "1")];
    owner.post("/accounts/invites", &one).await;
    assert_eq!(late.dev_login("kim@x.com", &kim).await.status, bad);
    assert_eq!(sam.get("/").await.status, StatusCode::OK);
    assert_eq!(coach.post("/invites", &more).await.status, bad);
}

/// The ids on the page for agreeing, in order, and the page.
async fn waiting(browser: &mut Browser<'_>) -> (Vec<String>, String) {
    let page = browser.get("/agree").await.body;
    let ids = page
        .split("name=\"shown\" value=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().to_string())
        .collect();
    (ids, page)
}

#[tokio::test]
async fn a_link_can_ask_for_roles_to_start_with() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let owner_app = owner.app_session().await;
    let access = async |session: &str| w.caller(session).await.1["access"].clone();

    // Only what an app declares, and only as the forms offer it.
    let form = owner.get("/invites/new").await.body;
    assert!(form.contains("name=\"me.weight\"") && form.contains(">Coach (read only)<"));
    assert!(!form.contains("me.warmups"), "it has no roles");
    for field in ["me.weight", "them.nowhere"] {
        let bad = [("name", "Sam"), (field, "admin")];
        let status = owner.post("/invites", &bad).await.status;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}");
    }

    let ask = [
        ("name", "Sam"),
        ("me.weight", "coach"),
        ("them.weight", "viewer"),
    ];
    let link = owner.new_link("/invites", &ask).await;
    // The next link starts from the same choices, and only their own.
    let picked = "value=\"coach\" selected";
    for form in ["/invites/new", "/links/new"] {
        assert_eq!(owner.get(form).await.body.matches(picked).count(), 1);
    }
    let mut sam = Browser::new(&w);
    let page = sam.get(&format!("/invite?t={link}")).await.body;
    assert!(page.contains("owner would be your Coach (read only)"));
    assert!(page.contains("d be owner"));
    assert_eq!(sam.dev_login("sam@x.com", &link).await.location, "/agree");
    let sam_app = sam.app_session().await;
    assert!(!sam.get("/links/new").await.body.contains("selected"));

    // Joining is not agreeing.
    assert_eq!(access(&owner_app).await, json!([]));
    assert_eq!(access(&sam_app).await, json!([]));
    assert_eq!(
        w.sharing(&sam_app).await.len(),
        2,
        "it waits in the app too"
    );
    let (ids, page) = waiting(&mut sam).await;
    assert_eq!(ids.len(), 2);
    let coach = ids
        .iter()
        .find(|id| {
            let (_, line) = page.rsplit_once(&format!("value=\"{id}\"")).unwrap();
            line.split("</label>").next().unwrap().contains("Coach")
        })
        .unwrap();
    // Not somebody else's to answer, the one who asked included.
    let mut other = w.browser("other@x.com").await;
    for browser in [&mut other, &mut owner] {
        browser
            .post("/agree", &[("shown", coach), ("yes", coach)])
            .await;
        assert_eq!(browser.get("/agree").await.location, "/");
    }
    assert_eq!(access(&owner_app).await, json!([]));

    // One yes, one no. What was not on the page is not answered.
    sam.post("/agree", &[("yes", coach)]).await;
    assert_eq!(waiting(&mut sam).await.0.len(), 2);
    let answer = [("shown", &*ids[0]), ("shown", &*ids[1]), ("yes", coach)];
    assert_eq!(sam.post("/agree", &answer).await.location, "/");
    assert_eq!(access(&owner_app).await[0]["role"], "coach");
    assert_eq!(access(&sam_app).await, json!([]));
    assert_eq!(
        w.sharing(&sam_app).await.len(),
        1,
        "the no is not left waiting"
    );

    // Whoever asked is told, until they have seen it; whoever agreed knows.
    let news = w.sharing(&owner_app).await.remove(0);
    assert_eq!(news["fresh"], true);
    assert_eq!(w.sharing(&sam_app).await[0]["fresh"], false);
    let (yes, gone) = (StatusCode::NO_CONTENT, StatusCode::CONFLICT);
    assert_eq!(w.answer(&sam_app, "seen", &news["id"]).await, gone);
    assert_eq!(w.answer(&owner_app, "seen", &news["id"]).await, yes);
    assert_eq!(w.sharing(&owner_app).await[0]["fresh"], false);
    assert_eq!(w.answer(&owner_app, "seen", &news["id"]).await, gone);
    // Between two who have accounts. One that asks for nothing goes home.
    let link = sam.new_link("/links", &[("me.weight", "viewer")]).await;
    let page = other.get(&format!("/connect?t={link}")).await.body;
    assert!(page.contains("Sam would be your Viewer"));
    let res = other.post("/connect", &[("t", &link)]).await;
    assert_eq!(res.location, "/agree");
    let (ids, _) = waiting(&mut other).await;
    assert_eq!(ids.len(), 1);
    let unanswered = "said yes to you as their Viewer";
    assert!(sam.get("/").await.body.contains(unanswered));
    other
        .post("/agree", &[("shown", &ids[0]), ("yes", &ids[0])])
        .await;
    assert_eq!(access(&sam_app).await[0]["role"], "viewer");
    // Again, for what they have: nothing to ask.
    let link = sam.new_link("/links", &[("me.weight", "viewer")]).await;
    other.post("/connect", &[("t", &link)]).await;
    assert_eq!(other.get("/agree").await.location, "/");
}

#[tokio::test]
async fn a_deleted_account_is_gone_and_the_apps_are_told() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    let mut coach = w.browser("coach@x.com").await;
    let (sam_app, coach_app) = (sam.app_session().await, coach.app_session().await);
    let id = async |session: &str| {
        let caller = w.caller(session).await.1;
        caller["account"]["id"].as_str().unwrap().to_string()
    };
    let (sam_id, coach_id) = (id(&sam_app).await, id(&coach_app).await);
    let owner_id = id(&owner.app_session().await).await;
    sam.connect(&mut coach).await;
    w.ask(&sam_app, &json!(coach_id), "coach", true).await;
    let asked = w.sharing(&coach_app).await.remove(0)["id"].clone();
    w.answer(&coach_app, "accept", &asked).await;
    let deleted = async || {
        let (status, list) = w
            .api("weight-token", "GET", "/v1/deleted", Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        list["accounts"].clone()
    };

    // Not without confirming, not somebody else's, and never the owner's.
    let delete = "/accounts/delete";
    let yes = ("confirm", "DELETE");
    let bad = StatusCode::BAD_REQUEST;
    assert_eq!(sam.post(delete, &[]).await.status, bad);
    assert_eq!(sam.post(delete, &[("confirm", "delete")]).await.status, bad);
    let theirs = [("id", &*coach_id), yes];
    assert_eq!(
        sam.post(delete, &theirs).await.status,
        StatusCode::NOT_FOUND
    );
    let page = sam.get(&format!("{delete}?id={coach_id}")).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert_eq!(owner.post(delete, &[yes]).await.status, bad);
    assert_eq!(
        owner.post(delete, &[("id", &owner_id), yes]).await.status,
        bad
    );
    let nobody = Browser::new(&w).post(delete, &[yes]).await;
    assert_eq!(nobody.status, StatusCode::FORBIDDEN);
    assert_eq!(deleted().await, json!([]));

    assert!(sam.get(delete).await.body.contains("Delete your account"));
    assert_eq!(sam.post(delete, &[yes]).await.status, StatusCode::OK);
    assert_eq!(deleted().await, json!([sam_id]));
    assert_eq!(w.caller(&sam_app).await.0, StatusCode::NOT_FOUND);
    assert_eq!(w.caller(&coach_app).await.1["access"], json!([]));
    // Their Google login is nobody's again, and another invite is a new
    // account with nothing of the old one.
    assert_eq!(
        sam.dev_login("sam@x.com", "").await.status,
        StatusCode::FORBIDDEN
    );
    let mut sam = w.browser("sam@x.com").await;
    assert_ne!(id(&sam.app_session().await).await, sam_id);

    // The owner can delete somebody else's.
    let page = owner.get(&format!("{delete}?id={coach_id}")).await.body;
    assert!(page.contains("coach@x.com"));
    let res = owner.post(delete, &[("id", &coach_id), yes]).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(deleted().await.as_array().unwrap().len(), 2);
    assert_eq!(
        coach.dev_login("coach@x.com", "").await.status,
        StatusCode::FORBIDDEN
    );
    assert!(owner.get("/").await.body.contains("All accounts"));
}

#[tokio::test]
async fn settings_belong_to_one_account_in_one_app() {
    let w = world().await;
    let session = w.browser("sam@x.com").await.app_session().await;
    let other = w.browser("other@x.com").await.app_session().await;
    let put = async |token: &str, settings: Value| {
        let body = json!({"token": session, "settings": settings});
        w.api(token, "PUT", "/v1/settings", body).await.0
    };
    assert_eq!(
        put("weight-token", json!({"unit": "lb"})).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        put("weight-token", json!({"unit": "st"})).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(put("warmups-token", json!({})).await, StatusCode::NOT_FOUND);
    assert_eq!(
        w.caller(&session).await.1["settings"],
        json!({"unit": "lb"})
    );
    assert_eq!(w.caller(&other).await.1["settings"], json!({"unit": "kg"}));
}

#[tokio::test]
async fn the_internal_api_needs_a_token() {
    let w = world().await;
    for token in ["", "wrong", "backup-token"] {
        let (status, _) = w
            .api(token, "POST", "/v1/caller", json!({"token": "x"}))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    for (token, want) in [
        ("weight-token", StatusCode::UNAUTHORIZED),
        ("backup-token", StatusCode::OK),
    ] {
        assert_eq!(w.api(token, "GET", "/backup.db", Value::Null).await.0, want);
    }
    // None of it is on the public site.
    let mut browser = Browser::new(&w);
    for path in ["/v1/caller", "/v1/token", "/backup.db"] {
        assert_eq!(browser.get(path).await.status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn other_sites_cannot_post() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    for (name, value) in [
        ("sec-fetch-site", "same-site"),
        ("sec-fetch-site", "cross-site"),
        ("origin", "https://weight.test"),
        ("origin", "null"),
        ("x-neither", ""),
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/logout")
            .header(name, value)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            sam.send(req).await.status,
            StatusCode::FORBIDDEN,
            "{name}: {value}"
        );
    }
    assert!(sam.get("/").await.body.contains("Hi sam"));
}

#[tokio::test]
async fn names_are_escaped() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    owner.post("/name", &[("name", "<b>\"x")]).await;
    assert!(!owner.get("/").await.body.contains("<b>"));
}

/// Google's token endpoint, vouching for whoever `code` names.
async fn fake_google() -> Url {
    let app = Router::new().route(
        "/token",
        post(|body: String| async move {
            let form: BTreeMap<String, String> =
                url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
            assert_eq!(form["client_secret"], "shh");
            assert_eq!(form["redirect_uri"], format!("{SITE}/auth/google/callback"));
            // The test puts the nonce and the challenge in the code, as Google
            // would remember them from the first request.
            let mut code = form["code"].split('|');
            let mut next = || code.next().unwrap().to_string();
            let (email, nonce, challenge) = (next(), next(), next());
            assert_eq!(secret::challenge(&form["code_verifier"]), challenge);
            let claims = json!({
                "iss": "https://accounts.google.com", "aud": "client", "exp": 2_000_000_000,
                "nonce": nonce, "sub": format!("sub-{email}"), "email": email, "email_verified": true,
            });
            Json(json!({"id_token": format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims.to_string()))}))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url.parse().unwrap()
}

#[tokio::test]
async fn google_signs_the_owner_in() {
    let google = Google::new(
        "client".into(),
        "shh".into(),
        format!("{SITE}/auth/google/callback"),
    )
    .with_token_url(fake_google().await);
    let w = world_with(Login::Google(Box::new(google))).await;
    let mut owner = Browser::new(&w);
    // The development sign-in is not there.
    assert_eq!(
        owner.dev_login("owner@x.com", "").await.status,
        StatusCode::NOT_FOUND
    );

    let res = owner.get("/login/google?next=/share?t=x").await;
    let url = Url::parse(&res.location).unwrap();
    assert_eq!(url.host_str(), Some("accounts.google.com"));
    let q: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(q["scope"], "openid email");
    let callback = |email: &str, nonce: &str, state: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("code", &format!("{email}|{nonce}|{}", q["code_challenge"]))
            .append_pair("state", state)
            .finish();
        format!("/auth/google/callback?{query}")
    };

    let good = callback("Owner@x.com", &q["nonce"], &q["state"]);
    // In a browser that did not start it, or with another's state or token.
    assert_eq!(
        Browser::new(&w).get(&good).await.status,
        StatusCode::BAD_REQUEST
    );
    let res = owner
        .get(&callback("owner@x.com", &q["nonce"], "other"))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = owner
        .get(&callback("owner@x.com", "other", &q["state"]))
        .await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    let res = owner
        .get(&callback("sam@x.com", &q["nonce"], &q["state"]))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    let res = owner.get(&good).await;
    assert_eq!(
        (res.status, res.location.as_str()),
        (StatusCode::SEE_OTHER, "/share?t=x")
    );
    assert!(owner.get("/").await.body.contains("All accounts"));
}

const JOIN: (&str, &str) = ("/invite", "/passkeys/join");
const RECOVER: (&str, &str) = ("/recover", "/passkeys/recover");

#[tokio::test]
async fn an_invite_can_be_used_with_a_passkey_alone() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let form = [("name", "Sam"), ("them.weight", "viewer")];
    let invite = owner.new_link("/invites", &form).await;
    let phone = Phone::new(SITE);
    let mut sam = Browser::new(&w);
    let res = sam.make_passkey(JOIN.0, JOIN.1, &invite, &phone).await;
    assert_eq!(
        (res.status, &*res.location),
        (StatusCode::SEE_OTHER, "/agree")
    );
    let home = sam.get("/").await.body;
    assert!(home.contains("Hi Sam") && !home.contains("signed in as"));
    assert!(!home.contains("<strong>Google"));
    // It is the only way in, so it stays.
    assert!(!home.contains("/passkeys/remove") && home.contains("your only way in"));
    let credential = phone.make("")[0].1.clone();
    let res = sam.post("/passkeys/remove", &[("id", &credential)]).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert!(
        owner
            .get("/")
            .await
            .body
            .contains("signs in with a passkey")
    );

    // Once, like any invite.
    let again = Phone::new(SITE);
    let challenge = w
        .server
        .passkeys
        .challenge(crate::passkey::For::Invite(&invite), (w.server.now)());
    let res = Browser::new(&w)
        .submit(JOIN.1, ("t", &invite), again.make(&challenge))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // Another browser, on the way to an app.
    let mut other = Browser::new(&w);
    let login = other.get(&authorize(CALLBACK)).await.location;
    assert!(login.starts_with("/login?next="), "{login}");
    let res = other.use_passkey(&authorize(CALLBACK), &phone).await;
    assert_eq!(res.location, authorize(CALLBACK), "{}", res.body);
    let session = other.app_session().await;
    let (_, caller) = w.caller(&session).await;
    assert_eq!(caller["account"]["name"], "Sam");
    // Having no address is not having the address "".
    let (_, owned) = w
        .api(
            "weight-token",
            "POST",
            "/v1/owns",
            json!({"token": session, "emails": ["", " "]}),
        )
        .await;
    assert_eq!(owned["emails"], json!([]));

    // Nowhere but this site.
    let res = other.use_passkey("https://evil.test/", &phone).await;
    assert_eq!(res.location, "/");
}

#[tokio::test]
async fn a_passkey_is_added_used_and_removed() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    let phone = Phone::new(SITE);
    assert_eq!(
        Browser::new(&w).use_passkey("", &phone).await.status,
        StatusCode::FORBIDDEN
    );
    let res = sam.make_passkey("/", "/passkeys", "", &phone).await;
    assert_eq!(res.location, "/#signing-in", "{}", res.body);

    let mut other = Browser::new(&w);
    assert_eq!(other.use_passkey("", &phone).await.location, "/");
    assert!(other.get("/").await.body.contains("sam@x.com"));

    // Not by anybody else, signed in or not.
    let credential = phone.make("")[0].1.clone();
    let id = [("id", &*credential)];
    let mut alex = w.browser("alex@x.com").await;
    for (who, status) in [
        (&mut alex, StatusCode::NOT_FOUND),
        (&mut Browser::new(&w), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(who.post("/passkeys/remove", &id).await.status, status);
    }
    // Nor does a challenge from one account's page do for another's.
    let challenge = sam.challenge("/", "/passkeys").await;
    let made = Phone::new(SITE).make(&challenge);
    let res = alex.submit("/passkeys", ("t", ""), made).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    let res = sam.post("/passkeys/remove", &id).await;
    assert_eq!(res.location, "/#signing-in");
    let res = Browser::new(&w).use_passkey("", &phone).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_passkey_is_called_what_keeps_it_until_its_owner_says() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    let mut phone = Phone::new(SITE);
    phone.model = 0xd548826e_79b4_db40_a3d8_11116f7e8349_u128.to_be_bytes();
    sam.make_passkey("/", "/passkeys", "", &phone).await;
    let home = sam.get("/").await.body;
    assert!(home.contains("<strong>Bitwarden</strong>"), "{home}");

    let credential = phone.make("")[0].1.clone();
    let mut alex = w.browser("alex@x.com").await;
    for (who, to, status) in [
        (&mut alex, "Mine", StatusCode::NOT_FOUND),
        (&mut Browser::new(&w), "Mine", StatusCode::FORBIDDEN),
    ] {
        let form = [("id", &*credential), ("name", to)];
        assert_eq!(who.post("/passkeys/rename", &form).await.status, status);
    }
    for (to, status) in [
        ("  ", StatusCode::BAD_REQUEST),
        ("Vault <3", StatusCode::SEE_OTHER),
    ] {
        let form = [("id", &*credential), ("name", to)];
        assert_eq!(sam.post("/passkeys/rename", &form).await.status, status);
    }
    let home = sam.get("/").await.body;
    assert!(home.contains("<strong>Vault &#60;3</strong>"), "{home}");
    assert_eq!(sam.use_passkey("", &phone).await.location, "/");
}

#[tokio::test]
async fn disabling_and_deleting_stop_a_passkey() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    let phone = Phone::new(SITE);
    sam.make_passkey("/", "/passkeys", "", &phone).await;
    let id = owner.id_for("/accounts/disable").await.unwrap();
    let link = owner.new_link("/accounts/recover", &[("id", &id)]).await;
    owner.post("/accounts/disable", &[("id", &id)]).await;
    let res = Browser::new(&w).use_passkey("", &phone).await;
    assert!(res.body.contains("has been disabled"));
    // Nor does a link let them back in, or can one be made.
    let res = sam.get(&format!("/recover?t={link}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = owner.post("/accounts/recover", &[("id", &id)]).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    owner
        .post("/accounts/delete", &[("id", &id), ("confirm", "DELETE")])
        .await;
    let res = Browser::new(&w).use_passkey("", &phone).await;
    assert!(
        res.body.contains("isn&#39;t for an account") || res.body.contains("isn't for an account"),
        "{}",
        res.body
    );
}

#[tokio::test]
async fn the_owner_can_let_someone_back_in() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    let before = w.caller(&sam.app_session().await).await.1["account"]["id"].clone();
    let id = owner.id_for("/accounts/disable").await.unwrap();

    // Nobody else can, and not for the owner.
    let res = sam.post("/accounts/recover", &[("id", &id)]).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let mine = w.caller(&owner.app_session().await).await.1["account"]["id"].clone();
    let res = owner
        .post("/accounts/recover", &[("id", mine.as_str().unwrap())])
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    let old = owner.new_link("/accounts/recover", &[("id", &id)]).await;
    let link = owner.new_link("/accounts/recover", &[("id", &id)]).await;
    let mut lost = Browser::new(&w);
    let res = lost.get(&format!("/recover?t={old}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    // The owner trying it out does not use it.
    let res = owner.get(&format!("/recover?t={link}")).await;
    assert!(res.body.contains("somebody else"));

    let phone = Phone::new(SITE);
    let res = lost.make_passkey(RECOVER.0, RECOVER.1, &link, &phone).await;
    assert_eq!(res.location, "/", "{}", res.body);
    let after = w.caller(&lost.app_session().await).await.1["account"]["id"].clone();
    assert_eq!(after, before);
    let res = lost.get(&format!("/recover?t={link}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    let link = owner.new_link("/accounts/recover", &[("id", &id)]).await;
    w.advance(RECOVERY_LIFE);
    let res = lost.get(&format!("/recover?t={link}")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

impl Browser<'_> {
    /// The sentences on the history page, newest first.
    async fn history(&mut self, query: &str) -> Vec<String> {
        let page = self.get(&format!("/history{query}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let lines = page.body.split("<li><div>").skip(1);
        let text = |l: &str| l.split("<span>").next().unwrap().replace("&#39;", "'");
        lines.map(text).collect()
    }
}

#[tokio::test]
async fn the_history_tells_each_side_what_happened() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    owner.post("/name", &[("name", "Jo")]).await;
    let form = [("name", "Samuel"), ("them.weight", "coach"), ("limit", "2")];
    let invite = owner.new_link("/invites", &form).await;
    let mut sam = Browser::new(&w);
    sam.dev_login("sam@x.com", &invite).await;
    sam.post("/name", &[("name", "Sam")]).await;
    sam.post("/name", &[("name", "Sam")]).await; // the same: no change

    let (jo, me) = (owner.app_session().await, sam.app_session().await);
    let asked = w.sharing(&me).await[0]["id"].clone();
    w.answer(&me, "accept", &asked).await;
    assert_eq!(w.answer(&me, "accept", &asked).await, StatusCode::CONFLICT);
    let sam_id = w.caller(&me).await.1["account"]["id"].clone();
    w.ask(&jo, &sam_id, "viewer", false).await;
    let sharing = w.sharing(&me).await;
    let asked = sharing.iter().find(|s| s["state"] == "asking").unwrap();
    w.answer(&me, "end", &asked["id"]).await;
    w.ask(&jo, &sam_id, "viewer", false).await;
    let sharing = w.sharing(&jo).await;
    let mine = sharing.iter().find(|s| s["state"] == "asked").unwrap();
    w.answer(&jo, "end", &mine["id"]).await;
    let page = format!("/person?id={}", sam_id.as_str().unwrap());
    let page = owner.get(&page).await.body;
    let (_, rest) = page.split_once("name=\"id\" value=\"").unwrap();
    let id = rest.split('"').next().unwrap();
    owner.post("/grants/revoke", &[("id", id)]).await;
    let id = sam_id.as_str().unwrap();
    owner
        .post("/accounts/invites", &[("id", id), ("limit", "0")])
        .await;
    owner.post("/person/disconnect", &[("id", id)]).await;

    assert_eq!(
        sam.history("").await,
        [
            "Jo disconnected from you",
            "Jo stopped you inviting people",
            "Jo stopped you being their Coach (read only) in Weight tracker",
            "Jo stopped asking to be your Viewer in Weight tracker",
            "Jo asked to be your Viewer in Weight tracker",
            "You said no to Jo being your Viewer in Weight tracker",
            "Jo asked to be your Viewer in Weight tracker",
            "You agreed to be Jo's Coach (read only) in Weight tracker",
            "You changed your name from Samuel",
            "Jo asked you to be their Coach (read only) in Weight tracker",
            "You joined with Google, invited by Jo",
        ]
    );
    let theirs = owner.history("").await;
    assert_eq!(
        theirs[..3],
        [
            "You disconnected from Sam",
            "You stopped Sam inviting people",
            "You stopped Sam being your Coach (read only) in Weight tracker",
        ]
    );
    // By the name they have now, and from before they had joined.
    let invited = "You invited Sam, to be your Coach (read only) in Weight tracker, \
                   and let them invite 2 people";
    assert!(theirs.contains(&invited.to_string()), "{theirs:#?}");
    assert!(theirs.contains(&"Sam said no to you being their Viewer in Weight tracker".into()));
    // Where it was done.
    let page = sam.get("/history").await.body;
    assert!(page.contains(" · in Weight tracker</span>"));
}

#[tokio::test]
async fn the_history_is_nobody_elses() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    let mut alex = w.browser("alex@x.com").await;
    sam.post("/name", &[("name", "Secret")]).await;
    assert!(!alex.get("/history").await.body.contains("Secret"));
    assert!(owner.get("/history").await.body.contains("Secret"));
    let res = Browser::new(&w).get("/history").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // Nor by asking for theirs by name, or anyone's who is not a contact.
    let id = async |b: &mut Browser<'_>| {
        let session = b.app_session().await;
        let id = w.caller(&session).await.1["account"]["id"].clone();
        id.as_str().unwrap().to_string()
    };
    let (sams, owners) = (id(&mut sam).await, id(&mut owner).await);
    let res = alex.get(&format!("/history?with={sams}")).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // With the owner, what alex sees is what is between the two of them.
    let between = alex.history(&format!("?with={owners}")).await;
    assert_eq!(between, ["You joined with Google, invited by owner"]);
    let about = owner.history(&format!("?with={sams}")).await;
    assert_eq!(
        about,
        [
            "Secret changed their name from sam",
            "Secret joined with Google, invited by you"
        ]
    );
}

#[tokio::test]
async fn deleting_an_account_takes_its_names_out_of_the_history() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut alex = w.browser("alex@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    sam.post("/name", &[("name", "Samantha")]).await;
    alex.connect(&mut sam).await;
    let form = [("id", ""), ("confirm", "DELETE")];
    assert_eq!(
        sam.post("/accounts/delete", &form).await.status,
        StatusCode::OK
    );

    let all = owner.history("").await;
    assert!(!all.join("\n").to_lowercase().contains("sam"), "{all:#?}");
    assert!(all.contains(&"You invited somebody".into()));
    assert!(all.contains(&"You invited alex".into()));
    assert!(all.contains(&"A deleted account changed their name".into()));
    assert!(all.contains(&"Somebody deleted their own account".into()));
    assert_eq!(
        alex.history("").await[0],
        "An account connected with you was deleted, which ended anything they shared"
    );
    // Not merely off the page.
    let raw = w.server.db.backup().await.unwrap();
    let raw = String::from_utf8_lossy(&raw).to_lowercase();
    assert!(raw.contains("alex") && !raw.contains("samantha"));
    assert!(!raw.contains("\"name\":\"sam\""));
}

#[tokio::test]
async fn ways_in_are_in_the_history() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    let (phone, other) = (Phone::new(SITE), Phone::new(SITE));
    sam.make_passkey("/", "/passkeys", "", &phone).await;
    let credential = phone.make("")[0].1.clone();
    Browser::new(&w).use_passkey("", &phone).await;
    sam.post("/passkeys/remove", &[("id", &credential)]).await;
    sam.post("/passkeys/remove", &[("id", &credential)]).await;
    let id = owner.id_for("/accounts/disable").await.unwrap();
    let id = [("id", &*id)];
    let link = owner.new_link("/accounts/recover", &id).await;
    sam.make_passkey(RECOVER.0, RECOVER.1, &link, &other).await;
    sam.post("/logout/everywhere", &[]).await;
    owner.post("/accounts/disable", &id).await;
    owner.post("/accounts/disable", &id).await;
    for _ in 0..3 {
        Browser::new(&w).use_passkey("", &other).await;
        Browser::new(&w).dev_login("sam@x.com", "").await;
    }
    w.advance(2 * 60 * 60);
    Browser::new(&w).dev_login("sam@x.com", "").await;
    owner.post("/accounts/enable", &id).await;
    let all = owner.history(&format!("?with={}", id[0].1)).await;
    assert_eq!(
        all,
        [
            "You enabled sam's account",
            "sam tried to sign in while disabled",
            "sam tried to sign in while disabled",
            "You disabled sam's account",
            "sam signed out everywhere",
            "sam used a new sign-in link, and made a passkey with it",
            "You made a new sign-in link for sam",
            "sam removed a passkey",
            "sam signed in with a passkey",
            "sam added a passkey",
            "sam joined with Google, invited by you",
        ]
    );
}

#[tokio::test]
async fn the_history_comes_in_pages_and_runs_out() {
    let w = world().await;
    let mut owner = w.browser("owner@x.com").await;
    for i in 0..60 {
        owner.post("/name", &[("name", &format!("n{i}"))]).await;
    }
    let first = owner.history("").await;
    assert_eq!(first.len(), 50);
    assert_eq!(first[0], "You changed your name from n58");
    let page = owner.get("/history").await.body;
    let (_, older) = page.split_once("&amp;before=").unwrap();
    let before = older.split('"').next().unwrap();
    let second = owner.history(&format!("?with=&before={before}")).await;
    assert_eq!(second.len(), 11);
    assert_eq!(second[0], "You changed your name from n8");
    assert_eq!(second[10], "You signed in with Google");
    assert!(
        !owner
            .get(&format!("/history?before={before}"))
            .await
            .body
            .contains("Older")
    );

    let day = 24 * 60 * 60;
    w.advance(90 * day);
    owner.dev_login("owner@x.com", "").await;
    let all = owner.history(&format!("?before={before}")).await;
    assert_eq!(all.len(), 10, "the old sign-in is gone");
    w.advance(275 * day);
    owner.dev_login("owner@x.com", "").await;
    assert_eq!(owner.history("").await, ["You signed in with Google"]);
}

impl World {
    /// Who has been sent what since the last time, each as "phone: title".
    async fn told(&self, after: &mut i64) -> Vec<String> {
        *after = notify::tell(&self.server, *after).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let mut sent: Vec<String> = std::mem::take(&mut *self.server.push.sent.lock().unwrap())
            .into_iter()
            .map(|(endpoint, payload)| {
                let payload: Value = serde_json::from_str(&payload).unwrap();
                let phone = endpoint.rsplit('/').next().unwrap();
                format!("{phone}: {}", payload["title"].as_str().unwrap())
            })
            .collect();
        sent.sort();
        sent
    }

    async fn notify(&self, kind: &str, about: &str, path: &str) -> StatusCode {
        let body = json!({"kind": kind, "about": about, "path": path,
            "title": "{name} is quiet", "body": "For 3 days."});
        self.api("weight-token", "POST", "/v1/notify", body).await.0
    }
}

impl Browser<'_> {
    async fn turn_on(&mut self, phone: &str) -> Reply {
        let spki = Phone::new(SITE).make("")[3].1.clone();
        let spki = URL_SAFE_NO_PAD.decode(spki).unwrap();
        let point = URL_SAFE_NO_PAD.encode(&spki[spki.len() - 65..]);
        let endpoint = match phone.contains("//") {
            true => phone.to_string(),
            false => format!("https://fcm.googleapis.com/fcm/send/{phone}"),
        };
        let auth = URL_SAFE_NO_PAD.encode([7; 16]);
        let form = [
            ("endpoint", &*endpoint),
            ("p256dh", &point),
            ("auth", &auth),
        ];
        self.post("/notifications/devices", &form).await
    }

    async fn id(&mut self) -> String {
        let session = self.app_session().await;
        let caller = self.world.caller(&session).await.1;
        caller["account"]["id"].as_str().unwrap().to_string()
    }
}

#[tokio::test]
async fn people_are_told_what_happens_on_this_site() {
    let w = world().await;
    let mut seen = 0;
    let mut owner = w.browser("owner@x.com").await;
    assert_eq!(owner.turn_on("jo").await.status, StatusCode::SEE_OTHER);
    assert_eq!(w.told(&mut seen).await, ["jo: Notifications are on"]);
    let mut sam = w.browser("sam@x.com").await;
    sam.turn_on("sam").await;
    assert_eq!(
        w.told(&mut seen).await,
        [
            "jo: sam joined with Google, invited by you",
            "sam: Notifications are on"
        ]
    );

    // Asked, and told. Asked and answered already, and not.
    let (jo, me) = (owner.app_session().await, sam.app_session().await);
    let sam_id = json!(sam.id().await);
    w.ask(&jo, &sam_id, "coach", false).await;
    let asked = "sam: owner asked to be your Coach (read only) in Weight tracker";
    assert_eq!(w.told(&mut seen).await, [asked]);
    assert!(w.told(&mut seen).await.is_empty(), "told twice");
    w.ask(&jo, &sam_id, "viewer", false).await;
    let request = w.sharing(&me).await[0]["id"].clone();
    w.answer(&me, "accept", &request).await;
    let agreed = "jo: sam agreed to you being their Viewer in Weight tracker";
    assert_eq!(w.told(&mut seen).await, [agreed]);
    // What ends is in the history, and not news.
    let shared = w.sharing(&me).await[0]["id"].clone();
    w.answer(&me, "end", &shared).await;
    assert!(w.told(&mut seen).await.is_empty());

    let id = owner.id_for("/accounts/disable").await.unwrap();
    owner.new_link("/accounts/recover", &[("id", &id)]).await;
    sam.make_passkey("/", "/passkeys", "", &Phone::new(SITE))
        .await;
    assert_eq!(
        w.told(&mut seen).await,
        [
            "sam: You added a passkey",
            "sam: owner made a new sign-in link for you"
        ]
    );

    // Until they say otherwise.
    let form = [
        ("shown", "/sharing"),
        ("shown", "/security"),
        ("on", "/security"),
    ];
    sam.post("/notifications", &form).await;
    w.ask(&jo, &sam_id, "viewer", false).await;
    owner.new_link("/accounts/recover", &[("id", &id)]).await;
    assert_eq!(w.told(&mut seen).await.len(), 1);
}

#[tokio::test]
async fn a_phone_is_one_persons_until_they_leave_it() {
    let w = world().await;
    let mut seen = i64::MAX;
    let mut sam = w.browser("sam@x.com").await;
    let mut alex = w.browser("alex@x.com").await;
    let (sams, alexs) = (sam.id().await, alex.id().await);
    for b in [&mut sam, &mut alex] {
        let on = [("shown", "weight/self"), ("on", "weight/self")];
        b.post("/notifications", &on).await;
    }
    for bad in [
        "http://fcm.googleapis.com/x",
        "https://accounts.apps.svc.cluster.local/x",
    ] {
        assert_eq!(sam.turn_on(bad).await.status, StatusCode::BAD_REQUEST);
    }
    sam.turn_on("one").await;
    sam.turn_on("two").await;
    w.told(&mut seen).await;
    w.notify("self", &sams, "/").await;
    assert_eq!(
        w.told(&mut seen).await,
        ["one: sam is quiet", "two: sam is quiet"]
    );

    // Somebody else signs in on the second.
    alex.turn_on("two").await;
    w.told(&mut seen).await;
    w.notify("self", &sams, "/").await;
    w.notify("self", &alexs, "/").await;
    assert_eq!(
        w.told(&mut seen).await,
        ["one: sam is quiet", "two: alex is quiet"]
    );
    // Which was not sam's to take away.
    let page = alex.get("/").await.body;
    let (_, rest) = page.split_once("id=\"push-devices\" data-").unwrap();
    let device = rest.split('=').next().unwrap();
    let id = [("id", device)];
    sam.post("/notifications/devices/remove", &id).await;
    w.notify("self", &alexs, "/").await;
    assert_eq!(w.told(&mut seen).await, ["two: alex is quiet"]);
    for _ in 0..2 {
        let res = alex.post("/notifications/devices/remove", &id).await;
        assert_eq!(res.location, "/#notifications");
    }

    sam.post("/logout", &[]).await;
    w.notify("self", &sams, "/").await;
    w.notify("self", &alexs, "/").await;
    assert!(w.told(&mut seen).await.is_empty());

    // One that says it is gone is forgotten.
    alex.turn_on("gone").await;
    w.told(&mut seen).await;
    w.notify("self", &alexs, "/").await;
    assert!(w.told(&mut seen).await.is_empty());
}

#[tokio::test]
async fn an_app_tells_whoever_may_see() {
    let w = world().await;
    let mut seen = i64::MAX;
    let mut coach = w.browser("owner@x.com").await;
    let mut sam = w.browser("sam@x.com").await;
    let mut alex = w.browser("alex@x.com").await;
    for (b, phone) in [
        (&mut coach, "coach"),
        (&mut sam, "sam"),
        (&mut alex, "alex"),
    ] {
        b.turn_on(phone).await;
    }
    let sams = sam.id().await;
    // Offered only to somebody with a client.
    assert!(
        !coach
            .get("/")
            .await
            .body
            .contains("A client has gone quiet")
    );
    let (jo, me) = (coach.app_session().await, sam.app_session().await);
    w.ask(&jo, &json!(sams), "coach", false).await;
    let request = w.sharing(&me).await[0]["id"].clone();
    w.answer(&me, "accept", &request).await;
    assert!(
        coach
            .get("/")
            .await
            .body
            .contains("A client has gone quiet")
    );
    w.told(&mut seen).await;

    w.notify("quiet", &sams, "/u/x").await;
    assert!(w.told(&mut seen).await.is_empty(), "nobody has chosen it");
    for b in [&mut coach, &mut sam, &mut alex] {
        let on = [("shown", "weight/quiet"), ("on", "weight/quiet")];
        b.post("/notifications", &on).await;
    }
    w.notify("quiet", &sams, "/u/x").await;
    assert_eq!(w.told(&mut seen).await, ["coach: sam is quiet"]);

    for (kind, path) in [
        ("nonsense", "/"),
        ("quiet", "https://evil.test/"),
        ("quiet", "//evil.test"),
    ] {
        let status = w.notify(kind, &sams, path).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{kind} {path}");
    }
    assert_eq!(
        w.notify("quiet", "nobody", "/").await,
        StatusCode::NO_CONTENT
    );

    // No longer their coach.
    let shared = w.sharing(&me).await[0]["id"].clone();
    w.answer(&me, "end", &shared).await;
    w.notify("quiet", &sams, "/").await;
    assert!(w.told(&mut seen).await.is_empty());
}

#[test]
fn the_push_key_is_made_once_and_is_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("accounts.push-key");
    let key = notify::key(&path).unwrap();
    assert_eq!(notify::key(&path).unwrap(), key);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn backups_leave_phones_out() {
    let w = world().await;
    let mut sam = w.browser("sam@x.com").await;
    sam.turn_on("secret-phone").await;
    let raw = w.server.db.backup().await.unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("secret-phone"));
}

/// What the domain is told about whether somebody is signed in, if anything.
fn hint(res: &axum::response::Response) -> Option<&str> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .find(|c| c.starts_with("accounts-signed-in="))
}

#[tokio::test]
async fn an_app_can_ask_quietly() {
    let mut w = world().await;
    w.server.public_url = Arc::new("https://accounts.example.com".parse().unwrap());
    let quiet = format!("{}&quiet=true", authorize(CALLBACK));
    let get = async |uri: &str, cookie: &str| {
        let req = Request::builder()
            .uri(uri)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        web::router(&w.server).oneshot(req).await.unwrap()
    };

    // Nobody is signed in: back to the app, and the hint that said otherwise
    // is gone.
    let res = get(&quiet, "").await;
    let back = res.headers()[header::LOCATION].to_str().unwrap();
    assert!(back.starts_with(CALLBACK) && back.contains("error=signed_out"));
    assert!(back.contains("state=app"), "{back}");
    let gone = hint(&res).unwrap();
    assert!(gone.starts_with("accounts-signed-in=; Domain=example.com;"));
    assert!(gone.contains("Max-Age=0"));
    // An address nobody registered is still not one to send anyone to.
    let elsewhere = format!("{}&quiet=true", authorize("https://evil.test/"));
    assert_eq!(get(&elsewhere, "").await.status(), StatusCode::BAD_REQUEST);

    // Somebody is, and the hint holds no part of who.
    let who = Identity {
        subject: "owner@x.com".into(),
        email: "owner@x.com".into(),
    };
    let now = (w.server.now)();
    let signed_in = w.server.db.sign_in("dev", who, None, "", now).await;
    let crate::db::SignIn::Ok(token) = signed_in.unwrap() else {
        panic!("the owner could not sign in");
    };
    let res = get(&quiet, &format!("__Host-session={token}")).await;
    let back = res.headers()[header::LOCATION].to_str().unwrap();
    assert!(back.contains("code=") && !back.contains("error"), "{back}");
    assert!(
        hint(&res)
            .unwrap()
            .starts_with("accounts-signed-in=1; Domain=example.com;")
    );
}
