//! What the PCs talk to. Answers hold an acknowledgement, counts, and at enrolment the PC's own key.
//! Never add code, commands or addresses here: that would let a hacked server control every PC.

use std::net::SocketAddr;

use axum::{
    Json,
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    App, crypto,
    fmt::now,
    report::{Report, is_uuid, valid_hostname},
    rules::{Ctx, Severity, evaluate},
    store::Saved,
};

#[derive(Deserialize)]
pub struct Enrol {
    token: String,
    device_id: String,
    hostname: String,
}

fn refuse(code: StatusCode, error: &str) -> Response {
    (code, Json(json!({ "ok": false, "error": error }))).into_response()
}

fn broken(e: impl std::fmt::Display) -> Response {
    tracing::error!("database: {e}");
    refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
}

pub async fn enrol(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, body: Bytes) -> Response {
    let ip = peer.ip();
    let Ok(e) = serde_json::from_slice::<Enrol>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "bad_request");
    };
    if !is_uuid(&e.device_id) || !valid_hostname(&e.hostname) {
        return refuse(StatusCode::BAD_REQUEST, "bad_request");
    }
    if !app.limiter.attempt(ip) {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    }
    let key = crypto::random_secret();
    match app.store.enrol(&e.token, &e.device_id.to_lowercase(), &e.hostname, &key).await {
        Ok(Some(status)) => {
            app.limiter.success(ip);
            tracing::info!(%ip, hostname = ?e.hostname, status, "PC enrolled");
            Json(json!({ "ok": true, "status": status, "key": key })).into_response()
        }
        Ok(None) => {
            tracing::warn!(%ip, "enrolment refused");
            refuse(StatusCode::FORBIDDEN, "bad_token")
        }
        Err(e) => broken(e),
    }
}

pub async fn ingest(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let key = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let device = match app.store.device_by_key(key).await {
        Ok(Some(d)) => d,
        Ok(None) => return refuse(StatusCode::UNAUTHORIZED, "bad_key"),
        Err(e) => return broken(e),
    };
    match device.status.as_str() {
        "active" => {}
        "pending" => return refuse(StatusCode::FORBIDDEN, "waiting_for_approval"),
        _ => return refuse(StatusCode::FORBIDDEN, "key_cancelled"),
    }
    let report = match Report::from_untrusted(&body) {
        Ok(r) => r,
        Err(why) => {
            tracing::warn!(device = device.id, why, "report refused");
            return refuse(StatusCode::BAD_REQUEST, "bad_report");
        }
    };
    if !report.device_id.eq_ignore_ascii_case(&device.device_uuid) {
        return refuse(StatusCode::FORBIDDEN, "wrong_device");
    }
    match app.store.save_report(device.id, &report).await {
        Ok(Saved::New | Saved::Duplicate) => {}
        Ok(Saved::Conflict) => return refuse(StatusCode::CONFLICT, "report_id_used"),
        Ok(Saved::TooMany) => return refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_reports"),
        Err(e) => return broken(e),
    }
    let approvals = match app.store.approvals_for(device.id).await {
        Ok(a) => a,
        Err(e) => return broken(e),
    };
    let ctx = Ctx {
        approvals: &approvals,
        now: now(),
        utc_offset_minutes: app.config.utc_offset_minutes,
        limits: &app.config.thresholds,
    };
    let e = evaluate(&report, &ctx);
    tracing::info!(device = device.id, critical = e.count(Severity::Critical), "report stored");
    Json(json!({
        "ok": true,
        "critical": e.count(Severity::Critical),
        "warnings": e.count(Severity::Warning),
        "unknown": e.count(Severity::Unknown),
    }))
    .into_response()
}
