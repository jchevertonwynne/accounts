//! The cookies: the session, the sign-in in progress, and the hint to the apps
//! that there is a session.

use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};

use crate::Server;
use crate::db::SESSION_LIFE;

/// Long enough to find a password and a second factor.
const SIGN_IN_LIFE: i64 = 15 * 60;

/// __Host- makes the browser refuse the cookie unless it is Secure and for
/// this exact hostname, so no other app on the domain can plant one here.
/// Over plain http, which is only ever localhost, it could not be set at all.
fn name(s: &Server, base: &str) -> String {
    match s.public_url.scheme() {
        "https" => format!("__Host-{base}"),
        _ => base.to_string(),
    }
}

fn get(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, v)| *n == name && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

/// `value` must be base64url: nothing here escapes it.
fn set(s: &Server, base: &str, value: &str, max_age: i64, res: impl IntoResponse) -> Response {
    let secure = match s.public_url.scheme() {
        "https" => "; Secure",
        _ => "",
    };
    let cookie = format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        name(s, base)
    );
    let mut res = res.into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("base64url is a valid header"),
    );
    res
}

pub fn session(headers: &HeaderMap, s: &Server) -> Option<String> {
    get(headers, &name(s, "session"))
}

pub fn set_session(s: &Server, token: &str, res: impl IntoResponse) -> Response {
    hint(s, true, set(s, "session", token, SESSION_LIFE, res))
}

pub fn clear_session(s: &Server, res: impl IntoResponse) -> Response {
    hint(s, false, set(s, "session", "", 0, res))
}

/// Tells every app on the domain that somebody is signed in here, or is not,
/// by which one that they have not opened before knows to sign them in rather
/// than welcome them as a stranger. It says nothing of who, and nothing takes
/// it for proof: an app that goes by a wrong one is told so by `authorize`.
/// homelab-rs reads it, by the same name.
pub fn hint(s: &Server, signed_in: bool, res: impl IntoResponse) -> Response {
    let mut res = res.into_response();
    // accounts.example.com's apps are under example.com. On localhost there is
    // no such thing, and the apps there ask.
    let parent = s
        .public_url
        .domain()
        .and_then(|host| host.split_once('.'))
        .map(|(_, parent)| parent)
        .filter(|parent| parent.contains('.'));
    if let Some(parent) = parent {
        let (value, max_age) = match signed_in {
            true => ("1", SESSION_LIFE),
            false => ("", 0),
        };
        let cookie = format!(
            "accounts-signed-in={value}; Domain={parent}; Path=/; Max-Age={max_age}; \
             HttpOnly; SameSite=Lax; Secure"
        );
        res.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie).expect("a domain is a valid header"),
        );
    }
    res
}

pub fn sign_in(headers: &HeaderMap, s: &Server) -> Option<String> {
    get(headers, &name(s, "signin"))
}

pub fn set_sign_in(s: &Server, value: &str, res: impl IntoResponse) -> Response {
    set(s, "signin", value, SIGN_IN_LIFE, res)
}

pub fn clear_sign_in(s: &Server, res: impl IntoResponse) -> Response {
    set(s, "signin", "", 0, res)
}
