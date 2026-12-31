pub mod api;
pub mod approvals;
pub mod auth;
pub mod client_zip;
pub mod config;
pub mod crypto;
pub mod fmt;
pub mod guides;
pub mod lang;
pub mod report;
pub mod rules;
pub mod store;
pub mod ui;

/// Short names for the templates.
pub use lang::{en, t};

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};

pub struct Inner {
    pub store: store::Store,
    pub config: config::Config,
    pub guides: guides::Guides,
    pub cert_sha256: String,
    pub limiter: auth::Limiter,
    /// One-time code printed on the console. Present only while no password is set.
    pub setup_code: Mutex<Option<String>>,
    /// Argon2 needs about 19 MB per run, so logins are hashed a few at a time.
    pub hash_slots: tokio::sync::Semaphore,
}

pub type App = Arc<Inner>;

pub const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;

pub fn router(app: App) -> Router {
    let api = Router::new()
        .route("/api/v1/enrol", post(api::enrol).layer(DefaultBodyLimit::max(8 * 1024)))
        .route(
            "/api/v1/reports",
            post(api::ingest).layer(DefaultBodyLimit::max(MAX_REPORT_BYTES)),
        );
    let pages = Router::new()
        .route("/", get(ui::pc_list))
        .route("/setup", get(ui::setup_form).post(ui::setup))
        .route("/login", get(ui::login_form).post(ui::login))
        .route("/logout", post(ui::logout))
        .route("/lang", post(ui::set_lang))
        .route("/pc/{id}", get(ui::pc_page))
        .route("/pc/{id}/label", post(ui::set_label))
        .route("/pc/{id}/revoke", post(ui::revoke))
        .route("/pc/{id}/approve", post(ui::approve))
        .route("/pc/{id}/reject", post(ui::reject))
        .route("/pc/{id}/known", post(ui::approve_item))
        .route("/known", get(ui::known_page))
        .route("/known/undo", post(ui::undo_approval))
        .route("/add", get(ui::add_page))
        .route("/add/zip", post(ui::make_zip))
        .route("/add/cancel", post(ui::cancel_token))
        .route("/static/{name}", get(ui::static_file))
        .layer(DefaultBodyLimit::max(16 * 1024));
    api.merge(pages)
        .fallback(ui::not_found)
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// Runs before every request: LAN check, cross-site check and security headers.
async fn guard(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let ip: IpAddr = peer.ip().to_canonical();
    if !ip.is_loopback() && !app.config.allows(ip) {
        tracing::warn!(%ip, "refused: address is not in allowed_networks");
        return StatusCode::FORBIDDEN.into_response();
    }
    let is_api = req.uri().path().starts_with("/api/");
    let is_static = req.uri().path().starts_with("/static/");
    if req.method() == Method::POST && !is_api {
        let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if origin != Some(app.config.origin().as_str()) {
            tracing::warn!(%ip, ?origin, "refused: form came from another site");
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let language = lang::Lang::from_code(auth::named_cookie(req.headers(), lang::COOKIE));
    // After a form the address may not be a page, so the language buttons go to a page that is.
    let back = match (req.method(), req.uri().path()) {
        (&Method::GET, _) => req.uri().path_and_query().map_or("/", |p| p.as_str()),
        (_, path @ ("/login" | "/setup")) => path,
        _ => "/",
    };
    let back = back.to_string();
    let mut res = lang::scope(language, back, next.run(req)).await;
    let h = res.headers_mut();
    let mut set = |k: header::HeaderName, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; \
         form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    // Not "no-referrer": that makes browsers send "Origin: null" with our own forms.
    set(header::REFERRER_POLICY, "same-origin");
    if is_static {
        set(header::CACHE_CONTROL, "private, max-age=3600");
    } else {
        set(header::CACHE_CONTROL, "no-store");
    }
    res
}
