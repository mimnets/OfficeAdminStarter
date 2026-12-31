//! Goes through the real router: enrolment, reports, login and pages.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, atomic::{AtomicU32, Ordering}},
};

use axum::{Router, body::Body, extract::ConnectInfo, http::{Request, StatusCode, header}, response::Response};
use http_body_util::BodyExt;
use officeadminstarter_server::{Inner, MAX_REPORT_BYTES, auth::Limiter, config::Config, guides::Guides, router, store::Store};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORIGIN: &str = "https://192.168.0.50:8443";
const CODE: &str = "AAAA-BBBB-CCCC-DDDD";
const UUID: &str = "11111111-1111-4111-8111-111111111111";

struct Server {
    router: Router,
    app: Arc<Inner>,
    dir: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn server() -> Server {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("officeadminstarter-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).unwrap();
    let config = Config::parse(
        "public_ip = \"192.168.0.50\"\ndata_dir = \"unused\"\nallowed_networks = [\"192.168.0.0/24\"]",
    )
    .unwrap();
    let app = Arc::new(Inner {
        store: Store::open(&dir.join("t.db")).await.unwrap(),
        config,
        guides: Guides::load(),
        cert_sha256: "ab".repeat(32),
        limiter: Limiter::default(),
        setup_code: Mutex::new(Some(CODE.into())),
        hash_slots: tokio::sync::Semaphore::new(2),
    });
    Server { router: router(app.clone()), app, dir }
}

impl Server {
    async fn send(&self, ip: &str, mut req: Request<Body>) -> Response {
        let peer: SocketAddr = format!("{ip}:50000").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        self.router.clone().oneshot(req).await.unwrap()
    }

    async fn api(&self, path: &str, key: &str, body: impl Into<Body>) -> (StatusCode, Value) {
        let req = Request::post(path).header("authorization", format!("Bearer {key}")).body(body.into()).unwrap();
        let res = self.send("192.168.0.7", req).await;
        let status = res.status();
        (status, serde_json::from_str(&text(res).await).unwrap_or(Value::Null))
    }

    async fn enrol(&self, token: &str, uuid: &str, host: &str) -> (StatusCode, Value) {
        self.api("/api/v1/enrol", "", json!({"token": token, "device_id": uuid, "hostname": host}).to_string()).await
    }

    /// Enrols a PC that is active at once and returns its key.
    async fn pc(&self, uuid: &str, host: &str) -> String {
        self.app.store.add_token("good", 3600).await.ok();
        let (code, v) = self.enrol("good", uuid, host).await;
        assert_eq!((code, &v["status"]), (StatusCode::OK, &json!("active")));
        v["key"].as_str().unwrap().into()
    }

    async fn form(&self, path: &str, cookie: &str, origin: &str, body: &str) -> Response {
        let req = Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, origin)
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send("192.168.0.9", req).await
    }

    async fn get(&self, path: &str, cookie: &str) -> Response {
        self.send("192.168.0.9", Request::get(path).header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await
    }

    /// Does the first setup and returns the session cookie.
    async fn log_in(&self) -> String {
        let r = self
            .form("/setup", "", ORIGIN, &format!("code={CODE}&password=long-enough-1&again=long-enough-1"))
            .await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        cookie(&r)
    }
}

fn cookie(r: &Response) -> String {
    let full = r.headers()[header::SET_COOKIE].to_str().unwrap();
    for part in ["Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(full.contains(part), "{part}");
    }
    full.split(';').next().unwrap().into()
}

async fn text(r: Response) -> String {
    String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned()
}

fn sample(name: &str, uuid: &str) -> String {
    let path = format!("{}/../testdata/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["device_id"] = uuid.into();
    v.to_string()
}

#[tokio::test]
async fn enrolment() {
    let s = server().await;
    assert_eq!(s.enrol("wrong", UUID, "PC-01").await.0, StatusCode::FORBIDDEN);
    s.app.store.add_token("old", -1).await.unwrap();
    assert_eq!(s.enrol("old", UUID, "PC-01").await.0, StatusCode::FORBIDDEN);
    s.app.store.add_token("gone", 3600).await.unwrap();
    let id = s.app.store.live_tokens().await.unwrap()[0].id;
    s.app.store.cancel_token(id).await.unwrap();
    assert_eq!(s.enrol("gone", UUID, "PC-01").await.0, StatusCode::FORBIDDEN);

    s.pc(UUID, "PC-01").await;
    // The same name again, in other letters: it waits, and its reports are refused until approved.
    let other = "22222222-2222-4222-8222-222222222222";
    let (_, v) = s.enrol("good", other, "pc-01").await;
    assert_eq!(v["status"], "pending");
    let key = v["key"].as_str().unwrap();
    let (code, v) = s.api("/api/v1/reports", key, sample("healthy", other)).await;
    assert_eq!((code, &v["error"]), (StatusCode::FORBIDDEN, &json!("waiting_for_approval")));
}

#[tokio::test]
async fn enrolment_guessing_is_limited() {
    let s = server().await;
    for _ in 0..5 {
        assert_eq!(s.enrol("guess", UUID, "X").await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(s.enrol("guess", UUID, "X").await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn approval_keeps_the_history() {
    let s = server().await;
    let old_key = s.pc(UUID, "PC-01").await;
    s.api("/api/v1/reports", &old_key, sample("healthy", UUID)).await;
    let old = s.app.store.devices().await.unwrap()[0].id;
    s.app.store.set_label(old, "Accounts").await.unwrap();
    s.enrol("good", UUID, "PC-01").await;
    let new = s.app.store.devices().await.unwrap().into_iter().find(|d| d.status == "pending").unwrap().id;
    s.app.store.approve(new, true).await.unwrap();
    let all = s.app.store.devices().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].id, all[0].label.as_str(), all[0].status.as_str()), (new, "Accounts", "active"));
    assert!(s.app.store.latest_report(new).await.unwrap().is_some());
    assert_eq!(s.api("/api/v1/reports", &old_key, sample("healthy", UUID)).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reports() {
    let s = server().await;
    let key = s.pc(UUID, "PC-07").await;
    let good = sample("infected", UUID);
    let (code, v) = s.api("/api/v1/reports", &key, good.clone()).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!((&v["critical"], &v["warnings"]), (&json!(9), &json!(3)));
    // Only an acknowledgement may go back to the PC.
    let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["critical", "ok", "unknown", "warnings"]);

    // The same report again is accepted but stored once.
    assert_eq!(s.api("/api/v1/reports", &key, good.clone()).await.0, StatusCode::OK);

    assert_eq!(s.api("/api/v1/reports", "", good.clone()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(s.api("/api/v1/reports", "bad", good.clone()).await.0, StatusCode::UNAUTHORIZED);

    // Another PC can use neither this PC's id nor its report id.
    let two = "22222222-2222-4222-8222-222222222222";
    let key2 = s.pc(two, "PC-08").await;
    assert_eq!(s.api("/api/v1/reports", &key2, good).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.api("/api/v1/reports", &key2, sample("infected", two)).await.0, StatusCode::CONFLICT);

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/malformed.json");
    assert_eq!(s.api("/api/v1/reports", &key, std::fs::read(path).unwrap()).await.0, StatusCode::BAD_REQUEST);
    let big = vec![b' '; MAX_REPORT_BYTES + 1];
    assert_eq!(s.api("/api/v1/reports", &key, big).await.0, StatusCode::PAYLOAD_TOO_LARGE);

    let id = s.app.store.devices().await.unwrap()[0].id;
    s.app.store.revoke(id).await.unwrap();
    let (code, v) = s.api("/api/v1/reports", &key, sample("healthy", UUID)).await;
    assert_eq!((code, &v["error"]), (StatusCode::FORBIDDEN, &json!("key_cancelled")));
}

#[tokio::test]
async fn pages_need_a_login() {
    let s = server().await;
    for path in ["/", "/pc/1", "/add"] {
        let r = s.get(path, "").await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{path}");
    }
    for path in ["/add/zip", "/add/cancel", "/pc/1/revoke", "/pc/1/approve", "/pc/1/reject", "/pc/1/label", "/logout"] {
        let r = s.form(path, "__Host-officeadminstarter=fake", ORIGIN, "csrf=x&id=1&label=x&same_pc=yes").await;
        assert_eq!(r.headers()[header::LOCATION], "/login", "{path}");
    }
}

#[tokio::test]
async fn setup_login_logout() {
    let s = server().await;
    let r = s.form("/setup", "", ORIGIN, "code=WRONG&password=long-enough-1&again=long-enough-1").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(s.app.store.password_hash().await.unwrap().is_none());
    let c = s.log_in().await;
    assert_eq!(s.get("/", &c).await.status(), StatusCode::OK);
    // The code works once.
    let r = s.form("/setup", "", ORIGIN, &format!("code={CODE}&password=another-one-2&again=another-one-2")).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get(header::SET_COOKIE).is_none());

    // Forms from another site, or without the page's own token, are refused.
    assert_eq!(s.form("/login", "", "https://evil.example", "password=long-enough-1").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(s.form("/add/zip", &c, ORIGIN, "csrf=wrong").await.status(), StatusCode::FORBIDDEN);

    let page = text(s.get("/", &c).await).await;
    let csrf = page.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let zip = s.form("/add/zip", &c, ORIGIN, &format!("csrf={csrf}")).await;
    assert_eq!(zip.headers()[header::CONTENT_TYPE], "application/zip");
    assert_eq!(s.app.store.live_tokens().await.unwrap().len(), 1);

    assert_eq!(s.form("/logout", &c, ORIGIN, &format!("csrf={csrf}")).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(s.get("/", &c).await.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn password_guessing_is_limited() {
    let s = server().await;
    s.log_in().await;
    for _ in 0..5 {
        s.form("/login", "", ORIGIN, "password=wrong").await;
    }
    let r = s.form("/login", "", ORIGIN, "password=long-enough-1").await;
    assert!(r.headers().get(header::SET_COOKIE).is_none(), "the right password must wait too");
}

#[tokio::test]
async fn only_the_office_network() {
    let s = server().await;
    let r = s.send("10.0.0.5", Request::get("/login").body(Body::empty()).unwrap()).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn hostile_text_stays_text() {
    let s = server().await;
    let c = s.log_in().await;
    let host = "<script>alert(1)</script>";
    let key = s.pc(UUID, host).await;
    assert_eq!(s.api("/api/v1/reports", &key, sample("hostile", UUID)).await.0, StatusCode::OK);
    let id = s.app.store.devices().await.unwrap()[0].id;
    for path in ["/".to_string(), format!("/pc/{id}"), "/?q=%3Cscript%3Ealert(1)%3C/script%3E".into()] {
        let r = s.get(&path, &c).await;
        let csp = r.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_string();
        assert!(csp.contains("default-src 'none'") && !csp.contains("unsafe"));
        let page = text(r).await;
        assert!(page.contains("alert(1)"), "{path}: the text itself is shown");
        assert!(!page.contains("<script>alert") && !page.contains("<img"), "{path}");
        assert!(!page.contains("style=\"") && !page.contains("onclick"), "{path}");
    }
}

#[tokio::test]
async fn pc_pages_show_the_right_things() {
    let s = server().await;
    let c = s.log_in().await;
    let key = s.pc(UUID, "PC-07").await;
    let id = s.app.store.devices().await.unwrap()[0].id;
    assert!(text(s.get(&format!("/pc/{id}"), &c).await).await.contains("রিপোর্ট আসেনি"));
    s.api("/api/v1/reports", &key, sample("infected", UUID)).await;
    let page = text(s.get(&format!("/pc/{id}"), &c).await).await;
    for wanted in ["৯টি জরুরি সমস্যা", "আগে এটি করুন", "Start-MpWDOScan", "-ExclusionExtension", "D:\\Accounts\\Tally"] {
        assert!(page.contains(wanted), "{wanted}");
    }
    assert!(!page.contains("Remove-MpPreference -ExclusionPath &#39;D:\\a"), "no command with an unsafe path");

    let two = "22222222-2222-4222-8222-222222222222";
    let key = s.pc(two, "PC-12").await;
    let (_, v) = s.api("/api/v1/reports", &key, sample("partial", two)).await;
    assert_eq!((&v["critical"], &v["warnings"], &v["unknown"]), (&json!(0), &json!(1), &json!(12)));
    assert_eq!(s.get("/pc/999", &c).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn known_items() {
    let s = server().await;
    let session = s.log_in().await;
    let other = "22222222-2222-4222-8222-222222222222";
    for (uuid, host) in [(UUID, "PC-A"), (other, "PC-B")] {
        let key = s.pc(uuid, host).await;
        let (code, _) = s.api("/api/v1/reports", &key, sample("infected", uuid).replace("aaaaaaaa-", if uuid == UUID { "aaaaaaaa-" } else { "bbbbbbbb-" })).await;
        assert_eq!(code, StatusCode::OK);
    }
    let page = text(s.get("/pc/1", &session).await).await;
    let csrf = page.split("name=\"csrf\" value=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let tool = page.split("value=\"sec.remote_tools\"").nth(1).expect("AnyDesk can be marked");
    let key = tool.split("value=\"").nth(1).unwrap().split('"').next().unwrap().replace("&#38;", "&");
    let encode = |v: &str| v.bytes().map(|b| format!("%{b:02X}")).collect::<String>();
    let body = |check: &str, key: &str, reason: &str, scope: &str, csrf: &str| {
        format!("csrf={}&check_id={check}&key={}&reason={}&scope={scope}", encode(csrf), encode(key), encode(reason))
    };
    let marked = |page: &str| page.contains("আপনার চেনা: helpdesk");

    // Refused: wrong form token, no reason, an item that is not in the report, a threat.
    assert!(!s.form("/pc/1/known", &session, ORIGIN, &body("sec.remote_tools", &key, "helpdesk", "one", "bad")).await.status().is_redirection());
    for (check, k, reason) in [("sec.remote_tools", key.as_str(), " "), ("sec.remote_tools", "made-up", "x"), ("sec.defender.threats", "", "x")] {
        let r = s.form("/pc/1/known", &session, ORIGIN, &body(check, k, reason, "one", &csrf)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{check}");
    }

    // One PC only.
    let r = s.form("/pc/1/known", &session, ORIGIN, &body("sec.remote_tools", &key, "helpdesk", "one", &csrf)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert!(marked(&text(s.get("/pc/1", &session).await).await));
    assert!(!marked(&text(s.get("/pc/2", &session).await).await));
    assert!(text(s.get("/known", &session).await).await.contains("PC-A"));

    // Undo, then every PC.
    s.form("/known/undo", &session, ORIGIN, &format!("csrf={}&id=1", encode(&csrf))).await;
    assert!(!marked(&text(s.get("/pc/1", &session).await).await));
    s.form("/pc/1/known", &session, ORIGIN, &body("sec.remote_tools", &key, "helpdesk", "all", &csrf)).await;
    assert!(marked(&text(s.get("/pc/2", &session).await).await));
}

#[tokio::test]
async fn english_pages() {
    let s = server().await;
    let bangla = |t: &str| t.chars().any(|c| ('\u{0980}'..='\u{09FF}').contains(&c));
    // Before login, and only back to a page of ours.
    let r = s.form("/lang", "", ORIGIN, "lang=en&back=%2Flogin").await;
    assert_eq!((r.status(), r.headers()[header::LOCATION].to_str().unwrap()), (StatusCode::SEE_OTHER, "/login"));
    let lang = r.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
    let r = s.form("/lang", "", ORIGIN, "lang=en&back=%2F%2Fevil.example").await;
    assert_eq!(r.headers()[header::LOCATION], "/");
    assert_eq!(s.form("/lang", "", "https://evil.example", "lang=en&back=%2F").await.status(), StatusCode::FORBIDDEN);

    let en = format!("{}; {lang}", s.log_in().await);
    for (n, name) in ["healthy", "infected", "partial"].iter().enumerate() {
        let uuid = format!("{}1111111-1111-4111-8111-111111111111", n + 1);
        let key = s.pc(&uuid, &format!("PC-{n}")).await;
        let (code, _) = s.api("/api/v1/reports", &key, sample(name, &uuid)).await;
        assert_eq!(code, StatusCode::OK);
    }
    for path in ["/", "/pc/1", "/pc/2", "/pc/3", "/add", "/known", "/nothing"] {
        let page = text(s.get(path, &en).await).await;
        assert!(page.contains("<html lang=\"en\">"), "{path}");
        // Only the button that leads back to Bangla, and a Bangla file name in the sample report.
        let rest = page.replace("বাংলা", "").replace("রিপোর্ট.lnk", "");
        let left: Vec<&str> = rest.lines().filter(|l| bangla(l)).collect();
        assert!(left.is_empty(), "{path}: {left:?}");
    }
    assert!(text(s.get("/pc/2", &en).await).await.contains("9 urgent"));
    // The same server still answers in Bangla without the cookie.
    assert!(text(s.get("/login", "").await).await.contains("<html lang=\"bn\">"));
}
