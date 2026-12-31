//! The web pages. Askama escapes every value, so text from a PC cannot become HTML.

use std::net::SocketAddr;

use askama::Template;
use axum::{
    Form,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::{
    App, auth,
    auth::Session,
    client_zip, crypto,
    fmt::{ago, date_time, now, num},
    guides::{Command, Guide, Risk},
    lang::{self, Lang, t},
    report::Report,
    rules::{Ctx, Evaluation, Finding, Severity, evaluate},
    store::Device,
    tf,
};

const TOKEN_DAYS: i64 = 7;

pub const INSTALL_COMMAND: &str = r#"powershell -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath 'C:\Program Files\OfficeAdminStarter-client.zip' -DestinationPath 'C:\Program Files\OfficeAdminStarter' -Force -ErrorAction Stop; & 'C:\Program Files\OfficeAdminStarter\Install-OfficeAdminStarter.ps1'""#;
pub const SCAN_COMMAND: &str =
    r#"powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\OfficeAdminStarter\Invoke-OfficeAdminStarter.ps1""#;
pub const UNINSTALL_COMMAND: &str =
    r#"powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\OfficeAdminStarter\Uninstall-OfficeAdminStarter.ps1""#;

type Page = Result<Response, Response>;

pub fn oops(e: impl std::fmt::Display) -> Response {
    tracing::error!("page failed: {e}");
    let page = MessagePage {
        title: t("সার্ভারে সমস্যা হয়েছে", "The server has a problem"),
        text: t("একটু পরে আবার চেষ্টা করুন। বারবার হলে সার্ভারের log দেখুন।", "Try again in a moment. If it keeps happening, look at the server log."),
    };
    (StatusCode::INTERNAL_SERVER_ERROR, Html(page.render().unwrap_or_default())).into_response()
}

fn show(page: impl Template) -> Page {
    Ok(Html(page.render().map_err(oops)?).into_response())
}

pub async fn not_found() -> Response {
    let page = MessagePage { title: t("পাতাটি পাওয়া যায়নি", "Page not found"), text: t("ঠিকানাটি ভুল, অথবা পাতাটি আর নেই।", "The address is wrong, or the page is gone.") };
    (StatusCode::NOT_FOUND, Html(page.render().unwrap_or_default())).into_response()
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage {
    title: &'static str,
    text: &'static str,
}

// ---- status words: always an icon and a word, never colour alone ----

pub struct Badge {
    pub class: &'static str,
    pub icon: &'static str,
    pub word: &'static str,
}

fn badge(s: Severity) -> Badge {
    let (class, icon, word) = match s {
        Severity::Critical => ("critical", "🔴", t("জরুরি", "Urgent")),
        Severity::Warning => ("warning", "🟡", t("সতর্কতা", "Warning")),
        Severity::Fine => ("fine", "🟢", t("ঠিক আছে", "Fine")),
        Severity::Unknown => ("unknown", "⚪", t("জানা যায়নি", "Unknown")),
    };
    Badge { class, icon, word }
}

fn no_report_badge() -> Badge {
    Badge { class: "unknown", icon: "⚪", word: t("রিপোর্ট আসেনি", "No report") }
}

// ---- language ----

#[derive(Deserialize)]
pub struct LangForm {
    lang: String,
    back: String,
}

/// Works before login too. The guard has already checked that the form came from our own page.
pub async fn set_lang(Form(f): Form<LangForm>) -> Response {
    let code = Lang::from_code(Some(&f.lang)).code();
    let cookie = format!("{}={code}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000", lang::COOKIE);
    ([(header::SET_COOKIE, cookie)], Redirect::to(lang::safe_back(&f.back))).into_response()
}

// ---- first password, login, logout ----

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    setup: bool,
    error: &'static str,
}

#[derive(Deserialize)]
pub struct SetupForm {
    code: String,
    password: String,
    again: String,
}

#[derive(Deserialize)]
pub struct LoginForm {
    password: String,
}

pub async fn login_form(State(app): State<App>) -> Page {
    if app.store.password_hash().await.map_err(oops)?.is_none() {
        return Ok(Redirect::to("/setup").into_response());
    }
    show(LoginPage { setup: false, error: "" })
}

pub async fn setup_form(State(app): State<App>) -> Page {
    if app.store.password_hash().await.map_err(oops)?.is_some() {
        return Ok(Redirect::to("/login").into_response());
    }
    show(LoginPage { setup: true, error: "" })
}

fn wait() -> &'static str {
    t("অনেকবার ভুল হয়েছে। ১৫ মিনিট পর আবার চেষ্টা করুন।", "Too many wrong tries. Try again in 15 minutes.")
}

pub async fn setup(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Form(f): Form<SetupForm>,
) -> Page {
    let error = |error| show(LoginPage { setup: true, error });
    if f.password.chars().count() < 10 {
        return error(t("পাসওয়ার্ড অন্তত ১০ অক্ষরের দিন।", "Use at least 10 characters for the password."));
    }
    if f.password != f.again {
        return error(t("দুই ঘরের পাসওয়ার্ড মেলেনি।", "The two passwords are not the same."));
    }
    if !app.limiter.attempt(peer.ip()) {
        return error(wait());
    }
    let expected = app.setup_code.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if !expected.is_some_and(|c| crypto::same(&c, f.code.trim().to_uppercase().as_str())) {
        return error(t("কোডটি মেলেনি। সার্ভারের log থেকে আবার দেখে লিখুন।", "The code is wrong. Look at it again in the server log."));
    }
    let _slot = app.hash_slots.acquire().await.map_err(oops)?;
    let hash = tokio::task::spawn_blocking(move || crypto::hash_password(&f.password))
        .await
        .map_err(oops)?
        .map_err(oops)?;
    if !app.store.set_first_password(&hash).await.map_err(oops)? {
        return Ok(Redirect::to("/login").into_response());
    }
    *app.setup_code.lock().unwrap_or_else(|e| e.into_inner()) = None;
    app.limiter.success(peer.ip());
    start_session(&app).await
}

pub async fn login(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Form(f): Form<LoginForm>,
) -> Page {
    if !app.limiter.attempt(peer.ip()) {
        tracing::warn!(ip = %peer.ip(), "login blocked for a while");
        return show(LoginPage { setup: false, error: wait() });
    }
    let Some(stored) = app.store.password_hash().await.map_err(oops)? else {
        return Ok(Redirect::to("/setup").into_response());
    };
    let _slot = app.hash_slots.acquire().await.map_err(oops)?;
    let ok = tokio::task::spawn_blocking(move || crypto::verify_password(&f.password, &stored)).await.map_err(oops)?;
    if !ok {
        tracing::warn!(ip = %peer.ip(), "wrong password");
        return show(LoginPage { setup: false, error: t("পাসওয়ার্ড মেলেনি।", "Wrong password.") });
    }
    app.limiter.success(peer.ip());
    start_session(&app).await
}

async fn start_session(app: &App) -> Page {
    let (token, csrf) = (crypto::random_secret(), crypto::random_secret());
    app.store.add_session(&token, &csrf).await.map_err(oops)?;
    Ok(([(header::SET_COOKIE, auth::set_cookie(&token))], Redirect::to("/")).into_response())
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

pub async fn logout(State(app): State<App>, s: Session, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Page {
    s.check(&f.csrf)?;
    if let Some(token) = auth::cookie(&headers) {
        app.store.end_session(token).await.map_err(oops)?;
    }
    Ok(([(header::SET_COOKIE, auth::clear_cookie())], Redirect::to("/login")).into_response())
}

// ---- all PCs ----

struct Latest {
    received_at: i64,
    report: Report,
    evaluation: Evaluation,
    stale: bool,
}

impl Latest {
    /// An old report says nothing about today, so it cannot be fine.
    fn status(&self) -> Severity {
        if self.stale { self.evaluation.overall.max(Severity::Unknown) } else { self.evaluation.overall }
    }
}

async fn latest(app: &App, device: i64) -> Result<Option<Latest>, Response> {
    let Some(stored) = app.store.latest_report(device).await.map_err(oops)? else { return Ok(None) };
    let report: Report = serde_json::from_str(&stored.json).map_err(oops)?;
    let limits = &app.config.thresholds;
    let approvals = app.store.approvals_for(device).await.map_err(oops)?;
    let ctx = Ctx { now: now(), utc_offset_minutes: app.config.utc_offset_minutes, limits, approvals: &approvals };
    Ok(Some(Latest {
        evaluation: evaluate(&report, &ctx),
        stale: ctx.now - stored.received_at > limits.stale_report_days * 86400,
        received_at: stored.received_at,
        report,
    }))
}

struct Row {
    id: i64,
    hostname: String,
    label: String,
    badge: Badge,
    problem: String,
    when: String,
    stale: bool,
    rank: (u8, usize, usize),
}

struct Waiting {
    id: i64,
    hostname: String,
    when: String,
}

struct Tile {
    key: &'static str,
    badge: Badge,
    count: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "list.html")]
struct ListPage {
    csrf: String,
    q: String,
    status: String,
    tiles: Vec<Tile>,
    waiting: Vec<Waiting>,
    rows: Vec<Row>,
    total: usize,
}

#[derive(Deserialize)]
pub struct Filter {
    #[serde(default)]
    q: String,
    #[serde(default)]
    status: String,
}

pub async fn pc_list(State(app): State<App>, s: Session, Query(f): Query<Filter>) -> Page {
    let t = now();
    let (mut rows, mut waiting) = (vec![], vec![]);
    for d in app.store.devices().await.map_err(oops)? {
        match d.status.as_str() {
            "active" => rows.push(row(&app, d, t).await?),
            "pending" => waiting.push(Waiting { id: d.id, hostname: d.hostname, when: ago(d.created_at, t) }),
            _ => {}
        }
    }
    rows.sort_by(|a, b| b.rank.cmp(&a.rank).then_with(|| a.hostname.to_lowercase().cmp(&b.hostname.to_lowercase())));
    let tile = |key, badge: Badge| Tile {
        key,
        count: num(rows.iter().filter(|r| r.badge.word == badge.word).count()),
        selected: f.status == key,
        badge,
    };
    let tiles = vec![
        tile("critical", badge(Severity::Critical)),
        tile("warning", badge(Severity::Warning)),
        tile("fine", badge(Severity::Fine)),
        tile("unknown", badge(Severity::Unknown)),
        tile("none", no_report_badge()),
    ];
    let total = rows.len();
    if let Some(chosen) = tiles.iter().find(|t| t.selected) {
        rows.retain(|r| r.badge.word == chosen.badge.word);
    }
    let q = f.q.trim().to_lowercase();
    rows.retain(|r| r.hostname.to_lowercase().contains(&q) || r.label.to_lowercase().contains(&q));
    show(ListPage { csrf: s.csrf, q: f.q, status: f.status, tiles, waiting, rows, total })
}

async fn row(app: &App, d: Device, time: i64) -> Result<Row, Response> {
    let mut row = Row {
        id: d.id,
        hostname: d.hostname,
        label: d.label,
        badge: no_report_badge(),
        problem: t("এখনো কোনো রিপোর্ট আসেনি", "No report has arrived yet").into(),
        when: t("নেই", "none").into(),
        stale: false,
        rank: (1, 0, 0),
    };
    if let Some(l) = latest(app, d.id).await? {
        let status = l.status();
        let e = &l.evaluation;
        row.badge = badge(status);
        row.problem = match e.findings.first() {
            Some(f) if f.severity != Severity::Fine => {
                let title = &app.guides.get(&f.check_id, f.variant).title;
                if f.severity == Severity::Unknown {
                    format!("{}: {title}", app.guides.name(&f.check_id))
                } else {
                    title.clone()
                }
            }
            _ => t("চেনা কোনো সমস্যা পাওয়া যায়নি", "No known problem was found").into(),
        };
        row.when = ago(l.received_at, time);
        row.stale = l.stale;
        let level = match status {
            Severity::Critical => 4,
            Severity::Warning => 3,
            Severity::Unknown => 2,
            Severity::Fine => 0,
        };
        row.rank = (level, e.count(Severity::Critical), e.count(Severity::Warning));
    }
    Ok(row)
}

// ---- one PC ----

struct CommandView {
    text: String,
    command: String,
    undo: String,
    icon: &'static str,
    word: &'static str,
    danger: bool,
}

impl CommandView {
    fn new(c: &Command) -> Self {
        let (icon, word) = match c.risk {
            Risk::Safe => ("🟢", t("কিছু বদলায় না", "changes nothing")),
            Risk::Changes => ("🟡", t("একটি সেটিং বদলায়", "changes a setting")),
            Risk::Danger => ("🔴", t("পিসি রিস্টার্ট করে বা কিছু সরায়", "restarts the PC or moves something")),
        };
        Self {
            text: c.text.clone(),
            command: c.command.clone(),
            undo: c.undo.clone().unwrap_or_default(),
            icon,
            word,
            danger: c.risk == Risk::Danger,
        }
    }
}

struct ItemView {
    icon: &'static str,
    word: &'static str,
    text: String,
    commands: Vec<CommandView>,
    manual: bool,
    /// Set when the owner can mark this item as known.
    key: String,
    approved: String,
}

struct Card {
    anchor: String,
    check_id: String,
    check_name: String,
    badge: Badge,
    open: bool,
    guide: Guide,
    items: Vec<ItemView>,
    commands: Vec<CommandView>,
    commands_hidden: bool,
}

struct Group {
    name: String,
    cards: Vec<Card>,
}

#[derive(Template)]
#[template(path = "pc.html")]
struct PcPage {
    csrf: String,
    id: i64,
    hostname: String,
    label: String,
    revoked: bool,
    badge: Badge,
    summary: String,
    received: String,
    received_ago: String,
    stale: bool,
    has_report: bool,
    not_admin: bool,
    reported_name: String,
    os: String,
    top: Vec<(String, String)>,
    groups: Vec<Group>,
    scan_command: &'static str,
}

pub async fn pc_page(State(app): State<App>, s: Session, Path(id): Path<i64>) -> Page {
    let Some(d) = app.store.device(id).await.map_err(oops)?.filter(|d| d.status != "pending") else {
        return Ok(not_found().await);
    };
    let mut page = PcPage {
        csrf: s.csrf,
        id,
        revoked: d.status == "revoked",
        hostname: d.hostname,
        label: d.label,
        badge: no_report_badge(),
        summary: t("এই পিসি থেকে এখনো কোনো রিপোর্ট আসেনি। নিচের স্ক্যান কমান্ডটি চালান।", "No report has arrived from this PC yet. Run the scan command below.").into(),
        received: String::new(),
        received_ago: String::new(),
        stale: false,
        has_report: false,
        not_admin: false,
        reported_name: String::new(),
        os: String::new(),
        top: vec![],
        groups: vec![],
        scan_command: SCAN_COMMAND,
    };
    if let Some(l) = latest(&app, id).await? {
        page.badge = badge(l.status());
        page.summary = summary(&l.evaluation);
        page.received = date_time(l.received_at, app.config.utc_offset_minutes);
        page.received_ago = ago(l.received_at, now());
        page.stale = l.stale;
        page.has_report = true;
        page.not_admin = !l.report.is_admin;
        if !l.report.hostname.eq_ignore_ascii_case(&page.hostname) {
            page.reported_name = l.report.hostname.clone();
        }
        page.os = format!("{} ({})", l.report.os.caption, l.report.os.build);
        page.top = l
            .evaluation
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Warning)
            .take(3)
            .map(|f| (anchor(f), app.guides.get(&f.check_id, f.variant).title.clone()))
            .collect();
        for f in &l.evaluation.findings {
            let name = app.guides.group(&f.check_id);
            let card = card(&app, f, l.evaluation.other_antivirus.is_some());
            match page.groups.iter_mut().find(|g| g.name == name) {
                Some(g) => g.cards.push(card),
                None => page.groups.push(Group { name: name.into(), cards: vec![card] }),
            }
        }
    }
    show(page)
}

fn anchor(f: &Finding) -> String {
    format!("c-{}", f.check_id.replace('.', "-"))
}

fn card(app: &App, f: &Finding, defender_off: bool) -> Card {
    let guide = app.guides.get(&f.check_id, f.variant).clone();
    let usable = |c: &&Command| !(c.defender && defender_off);
    let commands: Vec<CommandView> = guide.commands.iter().filter(usable).map(CommandView::new).collect();
    Card {
        anchor: anchor(f),
        check_id: f.check_id.clone(),
        check_name: app.guides.name(&f.check_id).into(),
        badge: badge(f.severity),
        open: f.severity >= Severity::Warning,
        commands_hidden: commands.len() < guide.commands.len(),
        commands,
        items: f
            .items
            .iter()
            .map(|i| {
                let b = badge(i.severity);
                let fixed = if i.severity >= Severity::Warning { app.guides.item_commands(&f.check_id, i.kind) } else { &[] };
                ItemView {
                    icon: b.icon,
                    word: b.word,
                    text: i.text.clone(),
                    commands: i.command.iter().chain(fixed).filter(usable).map(CommandView::new).collect(),
                    manual: i.manual,
                    key: i.key.clone().filter(|_| i.severity >= Severity::Warning).unwrap_or_default(),
                    approved: i.approved.clone().unwrap_or_default(),
                }
            })
            .collect(),
        guide,
    }
}

fn summary(e: &Evaluation) -> String {
    let (c, w, u) = (e.count(Severity::Critical), e.count(Severity::Warning), e.count(Severity::Unknown));
    let mut found = vec![];
    if c > 0 {
        found.push(tf!("{}টি জরুরি সমস্যা", "{} urgent", num(c)));
    }
    if w > 0 {
        found.push(tf!("{}টি সতর্কতা", "{} to look at", num(w)));
    }
    let mut s = if found.is_empty() {
        t("চেনা কোনো সমস্যা পাওয়া যায়নি।", "No known problem was found.").to_string()
    } else {
        tf!("{} পাওয়া গেছে।", "Problems found: {}.", found.join(t(" ও ", " and ")))
    };
    if u > 0 {
        s += &tf!(" {}টি পরীক্ষার ফল জানা যায়নি।", " Checks without a result: {}.", num(u));
    }
    s
}

#[derive(Deserialize)]
pub struct LabelForm {
    csrf: String,
    label: String,
}

pub async fn set_label(State(app): State<App>, s: Session, Path(id): Path<i64>, Form(f): Form<LabelForm>) -> Page {
    s.check(&f.csrf)?;
    let label: String = crate::report::clean(f.label.trim()).chars().take(60).collect();
    app.store.set_label(id, &label).await.map_err(oops)?;
    Ok(Redirect::to(&format!("/pc/{id}")).into_response())
}

pub async fn revoke(State(app): State<App>, s: Session, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Page {
    s.check(&f.csrf)?;
    app.store.revoke(id).await.map_err(oops)?;
    Ok(Redirect::to("/").into_response())
}

#[derive(Deserialize)]
pub struct ApproveForm {
    csrf: String,
    same_pc: String,
}

pub async fn approve(State(app): State<App>, s: Session, Path(id): Path<i64>, Form(f): Form<ApproveForm>) -> Page {
    s.check(&f.csrf)?;
    app.store.approve(id, f.same_pc == "yes").await.map_err(oops)?;
    Ok(Redirect::to("/").into_response())
}

pub async fn reject(State(app): State<App>, s: Session, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Page {
    s.check(&f.csrf)?;
    app.store.reject(id).await.map_err(oops)?;
    Ok(Redirect::to("/").into_response())
}

// ---- things the owner knows ----

#[derive(Deserialize)]
pub struct KnownForm {
    csrf: String,
    check_id: String,
    key: String,
    reason: String,
    scope: String,
}

pub async fn approve_item(State(app): State<App>, s: Session, Path(id): Path<i64>, Form(f): Form<KnownForm>) -> Page {
    s.check(&f.csrf)?;
    let reason: String = crate::report::clean(f.reason.trim()).chars().take(200).collect();
    // The item must really be in the newest report. This also keeps threats from being approved:
    // they have no key.
    // The text is kept in both languages for the page with all known items.
    let find = |l: Option<Latest>| {
        let finding = l?.evaluation.findings.into_iter().find(|x| x.check_id == f.check_id)?;
        finding.items.into_iter().find(|i| i.severity >= Severity::Warning && i.key.as_deref() == Some(&f.key))
    };
    let bn = find(lang::scope(Lang::Bn, String::new(), latest(&app, id)).await?);
    let en = find(lang::scope(Lang::En, String::new(), latest(&app, id)).await?);
    let (Some(bn), Some(en), false) = (bn, en, reason.is_empty()) else {
        let page = MessagePage {
            title: t("চিহ্ন দেওয়া যায়নি", "Could not mark it"),
            text: t("কারণের ঘরটি খালি ছিল, অথবা নতুন রিপোর্টে জিনিসটি আর নেই। পিসির পাতাটি আবার খুলে দেখুন।", "The reason was empty, or the item is no longer in the new report. Open the page of the PC again."),
        };
        return Ok((StatusCode::BAD_REQUEST, show(page)?).into_response());
    };
    let device = (f.scope != "all").then_some(id);
    app.store.add_approval(&f.check_id, &f.key, device, [&bn.text, &en.text], &reason).await.map_err(oops)?;
    Ok(Redirect::to(&format!("/pc/{id}#c-{}", f.check_id.replace('.', "-"))).into_response())
}

struct KnownView {
    id: i64,
    check_name: String,
    text: String,
    reason: String,
    place: String,
    when: String,
}

#[derive(Template)]
#[template(path = "known.html")]
struct KnownPage {
    csrf: String,
    rows: Vec<KnownView>,
}

pub async fn known_page(State(app): State<App>, s: Session) -> Page {
    let rows = app.store.approvals().await.map_err(oops)?;
    show(KnownPage {
        csrf: s.csrf,
        rows: rows
            .into_iter()
            .map(|r| KnownView {
                id: r.id,
                check_name: app.guides.name(&r.check_id).into(),
                text: if lang::en() && !r.item_text_en.is_empty() { r.item_text_en } else { r.item_text },
                reason: r.reason,
                place: r.hostname.unwrap_or_else(|| t("সব পিসি", "all PCs").into()),
                when: date_time(r.created_at, app.config.utc_offset_minutes),
            })
            .collect(),
    })
}

pub async fn undo_approval(State(app): State<App>, s: Session, Form(f): Form<CancelForm>) -> Page {
    s.check(&f.csrf)?;
    app.store.undo_approval(f.id).await.map_err(oops)?;
    Ok(Redirect::to("/known").into_response())
}

// ---- add a PC ----

struct TokenView {
    id: i64,
    created: String,
    expires: String,
}

#[derive(Template)]
#[template(path = "add.html")]
struct AddPage {
    csrf: String,
    tokens: Vec<TokenView>,
    days: String,
    install: &'static str,
    scan: &'static str,
    uninstall: &'static str,
}

pub async fn add_page(State(app): State<App>, s: Session) -> Page {
    let offset = app.config.utc_offset_minutes;
    let tokens = app.store.live_tokens().await.map_err(oops)?;
    show(AddPage {
        csrf: s.csrf,
        tokens: tokens
            .into_iter()
            .map(|t| TokenView {
                id: t.id,
                created: date_time(t.created_at, offset),
                expires: date_time(t.expires_at, offset),
            })
            .collect(),
        days: num(TOKEN_DAYS),
        install: INSTALL_COMMAND,
        scan: SCAN_COMMAND,
        uninstall: UNINSTALL_COMMAND,
    })
}

pub async fn make_zip(State(app): State<App>, s: Session, Form(f): Form<CsrfForm>) -> Page {
    s.check(&f.csrf)?;
    let token = crypto::random_secret();
    let zip = client_zip::build(&app.config.origin(), &app.cert_sha256, &token).map_err(oops)?;
    app.store.add_token(&token, TOKEN_DAYS * 86400).await.map_err(oops)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"OfficeAdminStarter-client.zip\""),
        ],
        zip,
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct CancelForm {
    csrf: String,
    id: i64,
}

pub async fn cancel_token(State(app): State<App>, s: Session, Form(f): Form<CancelForm>) -> Page {
    s.check(&f.csrf)?;
    app.store.cancel_token(f.id).await.map_err(oops)?;
    Ok(Redirect::to("/add").into_response())
}

// ---- files inside the program, so the pages work without internet ----

pub async fn static_file(Path(name): Path<String>) -> Response {
    let (kind, data): (&str, &'static [u8]) = match name.as_str() {
        "app.css" => ("text/css; charset=utf-8", include_bytes!("../static/app.css")),
        "app.js" => ("text/javascript; charset=utf-8", include_bytes!("../static/app.js")),
        "bengali-400.woff2" => ("font/woff2", include_bytes!("../static/bengali-400.woff2")),
        "bengali-700.woff2" => ("font/woff2", include_bytes!("../static/bengali-700.woff2")),
        "latin-400.woff2" => ("font/woff2", include_bytes!("../static/latin-400.woff2")),
        "latin-700.woff2" => ("font/woff2", include_bytes!("../static/latin-700.woff2")),
        "FONT-LICENSE.txt" => ("text/plain; charset=utf-8", include_bytes!("../static/FONT-LICENSE.txt")),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, kind)], data).into_response()
}
