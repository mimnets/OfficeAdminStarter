//! Turns facts from a PC into findings. The PC never decides how serious something is.

use serde_json::Value;

mod security;

use crate::{
    approvals::Approvals,
    config::Thresholds,
    fmt::{date_time, num, parse_utc},
    guides::{Command, Risk},
    lang::t,
    report::{Report, State},
    tf,
};

/// From best to worst, so `max` gives the overall status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Fine,
    Unknown,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub severity: Severity,
    pub text: String,
    /// Names the commands in guides.bn.toml (item_commands) that belong to this item.
    pub kind: &'static str,
    /// A stable fingerprint. Only items that have one can be approved by the owner.
    pub key: Option<String>,
    /// The owner's reason, when this item is approved.
    pub approved: Option<String>,
    /// A ready command for this one item, or None when the value is not safe inside a command.
    pub command: Option<Command>,
    /// Shown when there should be a command but the value is not safe to put in one.
    pub manual: bool,
}

impl Item {
    fn new(severity: Severity, text: impl Into<String>) -> Self {
        Self { severity, text: text.into(), kind: "", key: None, approved: None, command: None, manual: false }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub check_id: String,
    /// Which text in guides.bn.toml belongs to this result.
    pub variant: &'static str,
    pub severity: Severity,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone)]
pub struct Evaluation {
    /// Worst first.
    pub findings: Vec<Finding>,
    pub overall: Severity,
    /// Name of another active antivirus, if there is one. Defender commands do not work then.
    pub other_antivirus: Option<String>,
}

impl Evaluation {
    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }
}

pub struct Ctx<'a> {
    pub now: i64,
    pub utc_offset_minutes: i32,
    pub limits: &'a Thresholds,
    /// What the owner knows and accepts on this PC.
    pub approvals: &'a Approvals,
}

impl Ctx<'_> {
    /// Gives an item its fingerprint. An approved item no longer counts as a problem.
    fn known(&self, check_id: &str, key: String, mut item: Item) -> Item {
        if item.severity >= Severity::Warning
            && let Some(reason) = self.approvals.reason(check_id, &key)
        {
            item.severity = Severity::Fine;
            item.approved = Some(reason.to_string());
            item.command = None;
            item.manual = false;
        }
        item.key = Some(key);
        item
    }
}

/// Puts the worst first and picks the text that belongs to the worst one.
fn by_worst(mut items: Vec<Item>, fine: &'static str, warning: &'static str, critical: &'static str) -> RuleResult {
    items.sort_by_key(|i| std::cmp::Reverse(i.severity));
    Some(match items.first().map(|i| i.severity) {
        Some(Severity::Critical) => (critical, Severity::Critical, items),
        Some(Severity::Warning) => (warning, Severity::Warning, items),
        _ => (fine, Severity::Fine, items),
    })
}

/// What a rule returns. None means the facts were missing or made no sense: unknown, never fine.
type RuleResult = Option<(&'static str, Severity, Vec<Item>)>;
type Rule = fn(&Value, &Ctx) -> RuleResult;

/// Every check a quick report must contain. A missing one is shown as unknown.
pub const RULES: &[(&str, Rule)] = &[
    ("sec.defender.realtime", realtime),
    ("sec.defender.threats", threats),
    ("sec.shortcut_worm", security::shortcut_worm),
    ("sec.defender.exclusions", exclusions),
    ("sec.defender.signatures", security::signatures),
    ("sec.startup.tasks", security::startup_tasks),
    ("sec.startup.registry", security::startup_registry),
    ("sec.startup.folders", security::startup_folders),
    ("sec.files.scripts", security::script_files),
    ("sec.remote_tools", security::remote_tools),
    ("sec.admins", security::admins),
    ("sec.hardening", security::hardening),
    ("sys.disk_space", disk_space),
];

pub fn evaluate(report: &Report, ctx: &Ctx) -> Evaluation {
    let mut findings = Vec::new();
    for (id, rule) in RULES {
        let check = report.checks.iter().find(|c| c.id == *id);
        let result = match check {
            Some(c) if c.state == State::Ran => rule(&c.facts, ctx),
            _ => None,
        };
        let result = if *id == "sec.files.scripts" { security::raise_started(report, result) } else { result };
        findings.push(match result {
            Some((variant, severity, items)) => Finding { check_id: id.to_string(), variant, severity, items },
            None => {
                let why = match check {
                    None => t("রিপোর্টে এই পরীক্ষাটি নেই", "This check is not in the report").to_string(),
                    Some(c) => match c.state {
                        State::Timeout => t("সময় শেষ হয়ে গেছে", "It took too long").to_string(),
                        State::NotApplicable => t("পিসি বলেছে, এটি এখানে প্রযোজ্য নয়", "The PC says this does not apply here").to_string(),
                        State::Ran => t("তথ্য অসম্পূর্ণ ছিল", "The facts were incomplete").to_string(),
                        State::Failed => match &c.error {
                            Some(e) => tf!("পিসির বার্তা: {e}", "Message from the PC: {e}"),
                            None => t("পরীক্ষা চলেনি", "The check did not run").to_string(),
                        },
                    },
                };
                Finding {
                    check_id: id.to_string(),
                    variant: "unknown",
                    severity: Severity::Unknown,
                    items: vec![Item::new(Severity::Unknown, why)],
                }
            }
        });
    }
    for c in &report.checks {
        if !RULES.iter().any(|(id, _)| *id == c.id) {
            findings.push(Finding {
                check_id: c.id.clone(),
                variant: "new",
                severity: Severity::Unknown,
                items: vec![Item::new(Severity::Unknown, tf!("পরীক্ষার নাম: {}", "Name of the check: {}", c.id))],
            });
        }
    }
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    Evaluation {
        overall: findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Unknown),
        other_antivirus: report
            .checks
            .iter()
            .find(|c| c.id == "sec.defender.realtime" && c.state == State::Ran && !defender_active(&c.facts))
            .and_then(|c| active_antivirus(&c.facts)),
        findings,
    }
}

// ---- Defender: real-time protection ----

fn defender_active(f: &Value) -> bool {
    f["available"] == true
        && f["enabled"] == true
        && matches!(f["mode"].as_str(), None | Some("") | Some("Normal"))
}

fn active_antivirus(f: &Value) -> Option<String> {
    f["other_antivirus"]
        .as_array()?
        .iter()
        .find(|a| a["active"] == true)
        .and_then(|a| a["name"].as_str())
        .filter(|n| !n.trim().is_empty())
        .map(str::to_string)
}

fn realtime(f: &Value, _: &Ctx) -> RuleResult {
    let available = f["available"].as_bool()?;
    if available {
        f["enabled"].as_bool()?;
    }
    if defender_active(f) {
        return Some(("on", Severity::Fine, vec![]));
    }
    if let Some(name) = active_antivirus(f) {
        return Some(("other", Severity::Fine, vec![Item::new(Severity::Fine, tf!("চালু আছে: {name}", "Active: {name}"))]));
    }
    // Defender gave no answer although its service runs: we do not know, so we do not guess.
    if !available && f["service"] == "Running" {
        return None;
    }
    let mut items = vec![];
    if let Some(m) = f["mode"].as_str().filter(|m| !m.is_empty()) {
        items.push(Item::new(Severity::Critical, format!("Defender mode: {m}")));
    }
    if let Some(s) = f["service"].as_str().filter(|s| *s != "Running") {
        items.push(Item::new(Severity::Critical, format!("Defender service: {s}")));
    }
    Some(("off", Severity::Critical, items))
}

// ---- Defender: threats ----

fn threats(f: &Value, ctx: &Ctx) -> RuleResult {
    let threats = f["threats"].as_array()?;
    let detections = f["detections"].as_array()?;
    let name = |v: &Value| v["name"].as_str().filter(|s| !s.is_empty()).unwrap_or(t("নাম জানা যায়নি", "unknown name")).to_string();
    let mut items = vec![];
    let (mut active, mut executed, mut failed) = (false, false, false);

    for threat in threats {
        // A missing value is not "no".
        let is_active = threat["active"].as_bool()?;
        let did_run = threat["executed"].as_bool()?;
        active |= is_active;
        executed |= did_run;
        let state = match (is_active, did_run) {
            (true, true) => t("এখনো সক্রিয়, আর চালু হয়েছিল", "still active, and it had run"),
            (true, false) => t("এখনো সক্রিয়", "still active"),
            (false, true) => t("চালু হয়েছিল", "it had run"),
            (false, false) => continue,
        };
        items.push(Item::new(Severity::Critical, format!("{}: {state}", name(threat))));
    }

    // Newest first, so only the last action on the same threat and files counts.
    let mut sorted: Vec<(&Value, Option<i64>)> =
        detections.iter().map(|d| (d, d["time"].as_str().and_then(parse_utc))).collect();
    sorted.sort_by_key(|(_, t)| std::cmp::Reverse(t.unwrap_or(i64::MAX)));
    let mut seen = std::collections::HashSet::new();
    for (d, time) in sorted {
        if !seen.insert((d["threat_id"].to_string(), d["resources"].to_string())) {
            continue;
        }
        let ok = d["action_success"].as_bool()?;
        // An unreadable date counts as recent.
        let recent = time.is_none_or(|t| ctx.now - t <= ctx.limits.threat_recent_days * 86400);
        if ok && !recent {
            continue;
        }
        failed |= !ok;
        let when = time.map_or(t("সময় জানা যায়নি", "unknown time").into(), |t| date_time(t, ctx.utc_offset_minutes));
        let files: Vec<&str> =
            d["resources"].as_array().into_iter().flatten().filter_map(Value::as_str).take(3).collect();
        let (severity, result) = if ok {
            (Severity::Warning, t("আটকানো হয়েছে", "blocked"))
        } else {
            (Severity::Critical, t("Defender সরাতে পারেনি", "Defender could not remove it"))
        };
        items.push(Item::new(severity, tf!("{when}: {}, {result}। {}", "{when}: {}, {result}. {}", name(d), files.join("; "))));
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.severity));
    let more = items.len().saturating_sub(20);
    items.truncate(20);
    if more > 0 {
        items.push(Item::new(Severity::Warning, tf!("আরও {}টি আছে", "{} more", num(more))));
    }
    Some(match (executed, active, failed, items.is_empty()) {
        (true, ..) => ("executed", Severity::Critical, items),
        (_, true, ..) => ("active", Severity::Critical, items),
        (_, _, true, _) => ("failed", Severity::Critical, items),
        (_, _, _, false) => ("blocked", Severity::Warning, items),
        _ => ("none", Severity::Fine, items),
    })
}

// ---- Defender: exclusions ----

fn exclusions(f: &Value, ctx: &Ctx) -> RuleResult {
    let mut items = vec![];
    for (key, parameter, label, judge) in [
        ("paths", "ExclusionPath", t("ফোল্ডার বা ফাইল", "Folder or file"), risky_path as fn(&str) -> bool),
        ("processes", "ExclusionProcess", t("প্রোগ্রাম", "Program"), risky_process),
        ("extensions", "ExclusionExtension", t("ফাইলের ধরন", "File type"), risky_extension),
    ] {
        for v in f[key].as_array()? {
            let v = v.as_str()?;
            let severity = if judge(v) { Severity::Critical } else { Severity::Warning };
            let mut item = Item::new(severity, format!("{label}: {v}"));
            if safe_in_command(v) {
                item.command = Some(Command {
                    text: t("এই বাদ দেওয়া জায়গাটি তালিকা থেকে সরান", "Remove this place from the exclusions").into(),
                    risk: Risk::Changes,
                    command: format!("powershell -NoProfile -Command \"Remove-MpPreference -{parameter} '{v}'\""),
                    undo: Some(format!("powershell -NoProfile -Command \"Add-MpPreference -{parameter} '{v}'\"")),
                    defender: true,
                });
            } else {
                item.manual = true;
            }
            items.push(ctx.known("sec.defender.exclusions", format!("{key}|{}", v.trim().to_lowercase()), item));
        }
    }
    by_worst(items, "none", "some", "risky")
}

/// True if the value can sit between single quotes in PowerShell, inside double quotes in CMD.
/// Only plain ASCII passes: PowerShell also treats curly quotes as quotes, and the CMD font
/// and code page can damage other letters.
pub fn safe_in_command(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 260
        && v.bytes().all(|b| (b' '..=b'~').contains(&b) && !b"\"%^&|<>`$'!".contains(&b))
}

fn risky_extension(v: &str) -> bool {
    let v = v.trim().trim_start_matches(['*', '.']).to_lowercase();
    v.is_empty()
        || v.contains(['*', '?'])
        || [
            "exe", "dll", "scr", "com", "pif", "cpl", "msi", "sys", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
            "wsf", "hta", "lnk", "jar", "tmp",
        ]
        .contains(&v.as_str())
}

fn risky_process(v: &str) -> bool {
    let v = v.trim().replace('/', "\\").to_lowercase();
    let file = v.rsplit('\\').next().unwrap_or("");
    let stem = file.strip_suffix(".exe").unwrap_or(file);
    stem.trim_matches(['*', '.', '?']).is_empty()
        || [
            "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msbuild", "svchost",
            "explorer",
        ]
        .contains(&stem)
}

fn risky_path(v: &str) -> bool {
    let mut p = v.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    for (name, value) in [
        ("%systemdrive%", "c:"),
        ("%systemroot%", "c:\\windows"),
        ("%windir%", "c:\\windows"),
        ("%programdata%", "c:\\programdata"),
        ("%allusersprofile%", "c:\\programdata"),
        ("%public%", "c:\\users\\public"),
        ("%localappdata%", "c:\\users\\x\\appdata\\local"),
        ("%appdata%", "c:\\users\\x\\appdata\\roaming"),
        ("%userprofile%", "c:\\users\\x"),
        ("%temp%", "c:\\users\\x\\appdata\\local\\temp"),
        ("%tmp%", "c:\\users\\x\\appdata\\local\\temp"),
    ] {
        p = p.replace(name, value);
    }
    if let Some((_, ext)) = p.rsplit('\\').next().and_then(|last| last.split_once("*."))
        && risky_extension(ext)
    {
        return true;
    }
    let p = p.trim_end_matches(['\\', '*', '.', ' ']);
    let parts: Vec<&str> = p.split('\\').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        [] => true,
        [one] => one.ends_with(':') || one.contains('*'),
        [_, "users"] | [_, "users", _] => true,
        [_, "users", _, "appdata"] | [_, "users", _, "appdata", "local" | "roaming" | "locallow"] => true,
        [_, "users", _, "appdata", "local", "temp", ..] => true,
        [_, "windows"] | [_, "windows", "system32" | "syswow64"] | [_, "windows", "temp", ..] => true,
        [_, "programdata"] => true,
        [.., "temp" | "tmp"] => true,
        _ => false,
    }
}

// ---- Disk space ----

fn disk_space(f: &Value, ctx: &Ctx) -> RuleResult {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let drives = f["drives"].as_array().filter(|d| !d.is_empty())?;
    let mut items = vec![];
    for d in drives {
        let letter = d["drive"].as_str()?;
        let (free, total) = (d["free_bytes"].as_f64()?, d["total_bytes"].as_f64()?);
        if total <= 0.0 || free < 0.0 || free > total {
            return None;
        }
        let percent = free * 100.0 / total;
        let l = ctx.limits;
        let few_gb = total >= l.disk_gb_rule_min_size_gb * GB && free < l.disk_critical_gb * GB;
        let severity = if percent < l.disk_critical_percent || few_gb {
            Severity::Critical
        } else if percent < l.disk_warning_percent {
            Severity::Warning
        } else {
            Severity::Fine
        };
        items.push(Item::new(
            severity,
            tf!("{letter} ড্রাইভে {} GB খালি, মোট {} GB ({}%)", "{letter} has {} GB free of {} GB ({}%)", num(format!("{:.1}", free / GB)), num(format!("{:.0}", total / GB)), num(format!("{percent:.0}"))),
        ));
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.severity));
    Some(match items[0].severity {
        Severity::Critical => ("full", Severity::Critical, items),
        Severity::Warning => ("low", Severity::Warning, items),
        _ => ("ok", Severity::Fine, items),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_798_700_000; // 31 December 2026

    fn run(rule: Rule, facts: Value) -> Option<(&'static str, Severity)> {
        let limits = Thresholds::default();
        rule(&facts, &Ctx { now: NOW, utc_offset_minutes: 360, limits: &limits, approvals: &Approvals::default() }).map(|(v, s, _)| (v, s))
    }

    fn report(checks: Value) -> Report {
        serde_json::from_value(json!({
            "schema": 1, "report_id": "", "device_id": "", "hostname": "PC", "kind": "quick",
            "is_admin": true, "checks": checks
        }))
        .unwrap()
    }

    fn eval(checks: Value) -> Evaluation {
        let limits = Thresholds::default();
        evaluate(&report(checks), &Ctx { now: NOW, utc_offset_minutes: 360, limits: &limits, approvals: &Approvals::default() })
    }

    #[test]
    fn realtime_rule() {
        let on = json!({"available": true, "enabled": true, "mode": "Normal", "service": "Running", "other_antivirus": []});
        assert_eq!(run(realtime, on), Some(("on", Severity::Fine)));
        let off = json!({"available": true, "enabled": false, "mode": "Normal", "service": "Running", "other_antivirus": []});
        assert_eq!(run(realtime, off), Some(("off", Severity::Critical)));
        let passive = json!({"available": true, "enabled": true, "mode": "Passive Mode", "other_antivirus": []});
        assert_eq!(run(realtime, passive), Some(("off", Severity::Critical)));
        let other = json!({"available": true, "enabled": false, "mode": "Not running", "other_antivirus": [{"name": "ESET", "active": true}]});
        assert_eq!(run(realtime, other), Some(("other", Severity::Fine)));
        let other_off = json!({"available": true, "enabled": false, "mode": "Not running", "other_antivirus": [{"name": "ESET", "active": false}]});
        assert_eq!(run(realtime, other_off), Some(("off", Severity::Critical)));
        let removed = json!({"available": false, "service": "Stopped", "other_antivirus": []});
        assert_eq!(run(realtime, removed), Some(("off", Severity::Critical)));
        let silent = json!({"available": false, "service": "Running", "other_antivirus": []});
        assert_eq!(run(realtime, silent), None);
        assert_eq!(run(realtime, json!({})), None);
        assert_eq!(run(realtime, json!({"available": true})), None);
        assert_eq!(run(realtime, Value::Null), None);
    }

    #[test]
    fn threat_rule() {
        let t = |active: bool, executed: bool| json!({"id": 1, "name": "EICAR", "active": active, "executed": executed});
        let d = |time: &str, ok: bool| json!({"threat_id": 1, "name": "EICAR", "time": time, "resources": ["file:_C:\\a"], "action_success": ok});
        let f = |t: Vec<Value>, d: Vec<Value>| run(threats, json!({"threats": t, "detections": d}));
        assert_eq!(f(vec![], vec![]), Some(("none", Severity::Fine)));
        assert_eq!(f(vec![t(false, true)], vec![]), Some(("executed", Severity::Critical)));
        assert_eq!(f(vec![t(true, false)], vec![]), Some(("active", Severity::Critical)));
        assert_eq!(f(vec![t(false, false)], vec![d("2026-12-30T00:00:00Z", true)]), Some(("blocked", Severity::Warning)));
        assert_eq!(f(vec![t(false, false)], vec![d("2026-01-01T00:00:00Z", true)]), Some(("none", Severity::Fine)));
        assert_eq!(f(vec![], vec![d("2026-01-01T00:00:00Z", false)]), Some(("failed", Severity::Critical)));
        assert_eq!(f(vec![], vec![d("not a date", true)]), Some(("blocked", Severity::Warning)));
        // A later success on the same file replaces the earlier failure, whatever the order.
        assert_eq!(
            f(vec![], vec![d("2026-12-01T00:00:00Z", false), d("2026-12-30T00:00:00Z", true)]),
            Some(("blocked", Severity::Warning))
        );
        assert_eq!(run(threats, json!({"threats": [{"name": "x"}], "detections": []})), None);
        assert_eq!(run(threats, json!({"threats": []})), None);
    }

    #[test]
    fn exclusion_rule() {
        let f = |p: Vec<&str>| run(exclusions, json!({"paths": p, "processes": [], "extensions": []}));
        assert_eq!(f(vec![]), Some(("none", Severity::Fine)));
        assert_eq!(f(vec!["D:\\Accounts\\Tally"]), Some(("some", Severity::Warning)));
        for bad in [
            "C:\\", "c:", "D:\\*", "C:/", "*", "C:\\Users", "C:\\Users\\", "C:\\Users\\Karim", "C:\\Users\\*\\AppData",
            "%TEMP%", "%AppData%", "C:\\Windows\\Temp", "C:\\Users\\a\\AppData\\Local\\Temp\\x.exe", "D:\\Temp",
            "C:\\Windows", "C:\\ProgramData", "D:\\App\\*.exe",
        ] {
            assert_eq!(f(vec!["D:\\ok", bad]), Some(("risky", Severity::Critical)), "{bad}");
        }
        assert_eq!(f(vec!["C:\\Program Files\\Tally", "D:\\App\\*.dat"]), Some(("some", Severity::Warning)));
        let e = |x: &str| run(exclusions, json!({"paths": [], "processes": [], "extensions": [x]}));
        assert_eq!(e(".EXE"), Some(("risky", Severity::Critical)));
        assert_eq!(e("vbs"), Some(("risky", Severity::Critical)));
        assert_eq!(e("tsf"), Some(("some", Severity::Warning)));
        let p = |x: &str| run(exclusions, json!({"paths": [], "processes": [x], "extensions": []}));
        assert_eq!(p("C:\\Windows\\System32\\WScript.exe"), Some(("risky", Severity::Critical)));
        assert_eq!(p("tally.exe"), Some(("some", Severity::Warning)));
        assert_eq!(run(exclusions, json!({"paths": []})), None);
    }

    #[test]
    fn hostile_values_never_reach_a_command() {
        for bad in [
            "C:\\a'; calc; '", "C:\\a\" & calc", "%PATH%", "a^b", "a|b", "a<b", "a>b", "a`b", "$(calc)", "a\nb", "a\u{2019}b",
            "a\u{FFFD}b", "ফোল্ডার", "a!b", "",
        ] {
            assert!(!safe_in_command(bad), "{bad}");
        }
        assert!(safe_in_command("C:\\Program Files (x86)\\Tally ERP\\*"));

        let limits = Thresholds::default();
        let none = Approvals::default();
        let ctx = Ctx { now: NOW, utc_offset_minutes: 360, limits: &limits, approvals: &none };
        let (_, _, items) =
            exclusions(&json!({"paths": ["D:\\a'b", "D:\\ok"], "processes": [], "extensions": []}), &ctx).unwrap();
        assert!(items[0].command.is_none() && items[0].manual);
        assert_eq!(
            items[1].command.as_ref().unwrap().command,
            "powershell -NoProfile -Command \"Remove-MpPreference -ExclusionPath 'D:\\ok'\""
        );
    }

    #[test]
    fn disk_rule() {
        const GB: f64 = 1024.0 * 1024.0 * 1024.0;
        let f = |free: f64, total: f64| {
            run(disk_space, json!({"drives": [{"drive": "C:", "free_bytes": free * GB, "total_bytes": total * GB}]}))
        };
        assert_eq!(f(100.0, 200.0), Some(("ok", Severity::Fine)));
        assert_eq!(f(20.0, 200.0), Some(("low", Severity::Warning)));
        assert_eq!(f(9.0, 200.0), Some(("full", Severity::Critical)));
        assert_eq!(f(4.0, 60.0), Some(("full", Severity::Critical)), "6 percent, but under 5 GB");
        assert_eq!(f(0.5, 1.0), Some(("ok", Severity::Fine)), "small partition");
        assert_eq!(f(5.0, 1.0), None);
        assert_eq!(run(disk_space, json!({"drives": []})), None);
        assert_eq!(run(disk_space, json!({"drives": [{"drive": "C:"}]})), None);
    }

    #[test]
    fn unknown_is_never_fine() {
        let good_disk = json!({"id": "sys.disk_space", "state": "ran", "facts": {"drives": [{"drive": "C:", "free_bytes": 5e11, "total_bytes": 1e12}]}});
        let e = eval(json!([good_disk]));
        assert_eq!(e.overall, Severity::Unknown);
        assert_eq!(e.count(Severity::Unknown), RULES.len() - 1);
        for state in ["failed", "timeout", "not_applicable"] {
            let e = eval(json!([{"id": "sys.disk_space", "state": state, "facts": good_disk["facts"]}]));
            assert_eq!(e.count(Severity::Fine), 0, "{state}");
        }
        assert_eq!(eval(json!([])).overall, Severity::Unknown);
    }

    #[test]
    fn checks_from_a_newer_collector_are_shown() {
        let e = eval(json!([{"id": "sec.future", "state": "ran", "facts": {}}]));
        assert!(e.findings.iter().any(|f| f.check_id == "sec.future" && f.severity == Severity::Unknown));
    }
}
