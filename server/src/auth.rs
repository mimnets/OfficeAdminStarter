use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Redirect, Response},
};

use crate::App;

pub const IDLE_SECONDS: i64 = 30 * 60;
pub const MAX_SECONDS: i64 = 12 * 3600;
const COOKIE: &str = "__Host-officeadminstarter";

/// Counts failed logins and failed enrolments for each address.
#[derive(Default)]
pub struct Limiter {
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Limiter {
    const MAX: u32 = 5;
    const WINDOW: Duration = Duration::from_secs(15 * 60);

    /// Counts one attempt before it is checked, so parallel guesses are counted too.
    /// Returns false when this address must wait.
    pub fn attempt(&self, ip: IpAddr) -> bool {
        let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, since)| since.elapsed() < Self::WINDOW);
        let entry = map.entry(ip).or_insert((0, Instant::now()));
        entry.0 += 1;
        entry.0 <= Self::MAX
    }

    pub fn success(&self, ip: IpAddr) {
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip);
    }
}

/// A logged-in owner. Any page that takes this as an argument needs a login.
pub struct Session {
    pub csrf: String,
}

impl Session {
    pub fn check(&self, csrf: &str) -> Result<(), Response> {
        if crate::crypto::same(&self.csrf, csrf) { Ok(()) } else { Err(StatusCode::FORBIDDEN.into_response()) }
    }
}

impl FromRequestParts<App> for Session {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Response> {
        if let Some(token) = cookie(&parts.headers) {
            match app.store.use_session(token, IDLE_SECONDS, MAX_SECONDS).await {
                Ok(Some(csrf)) => return Ok(Self { csrf }),
                Ok(None) => {}
                Err(e) => return Err(crate::ui::oops(e)),
            }
        }
        Err(Redirect::to("/login").into_response())
    }
}

pub fn cookie(headers: &HeaderMap) -> Option<&str> {
    named_cookie(headers, COOKIE)
}

pub fn named_cookie<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(name, _)| *name == wanted)
        .map(|(_, value)| value)
}

pub fn set_cookie(token: &str) -> String {
    format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict")
}

pub fn clear_cookie() -> String {
    format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sixth_attempt_waits() {
        let l = Limiter::default();
        let ip: IpAddr = "192.168.0.9".parse().unwrap();
        assert!((0..5).all(|_| l.attempt(ip)));
        assert!(!l.attempt(ip));
        assert!(l.attempt("192.168.0.10".parse().unwrap()));
        l.success(ip);
        assert!(l.attempt(ip));
    }
}
