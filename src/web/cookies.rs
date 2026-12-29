//! The two cookies: the session, and the sign-in in progress.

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
    set(s, "session", token, SESSION_LIFE, res)
}

pub fn clear_session(s: &Server, res: impl IntoResponse) -> Response {
    set(s, "session", "", 0, res)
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
