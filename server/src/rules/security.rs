//! Rules for startup items, the shortcut worm, remote control tools, administrators and settings.

use serde_json::Value;

use super::{Ctx, Item, RuleResult, Severity, by_worst, safe_in_command};
use crate::{
    crypto::sha256_hex,
    fmt::{bn, date_time, parse_utc},
    guides::{Command, Risk},
    report::{Report, State},
};

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

/// Lower case, plain backslashes, and one name for every user's folder, so an approval for all PCs fits.
fn norm(path: &str) -> String {
    let p = path.trim().trim_matches('"').replace('/', "\\").to_lowercase();
    match p.find(":\\users\\") {
        Some(at) => {
            let start = at + ":\\users\\".len();
            let end = p[start..].find('\\').map_or(p.len(), |e| start + e);
            if &p[start..end] == "public" { p } else { format!("{}*{}", &p[..start], &p[end..]) }
        }
        None => p,
    }
}

// ---- files ----

fn signed(f: &Value) -> bool {
    f["exists"] == true && f["signature"] == "Valid" && !text(f, "signer").is_empty()
}

fn signed_by_microsoft(f: &Value) -> bool {
    signed(f) && text(f, "signer").split(',').any(|p| p.trim() == "O=Microsoft Corporation")
}

/// The company name out of "CN=..., O=AnyDesk Software GmbH, ...".
fn signer_name(f: &Value) -> &str {
    let s = text(f, "signer");
    s.split(", ").find_map(|p| p.strip_prefix("O=")).unwrap_or(s).trim_matches('"')
}

/// What identifies a file: the signer if the signature is good, otherwise the content.
fn identity(f: &Value) -> String {
    if signed(f) { format!("signer:{}", text(f, "signer")) } else { format!("sha256:{}", text(f, "sha256")) }
}

/// Folders only an administrator can write to.
fn protected(path: &str) -> bool {
    let p = path.to_lowercase();
    let Some(rest) = p.get(1..).and_then(|r| r.strip_prefix(":\\")) else { return false };
    (rest.starts_with("windows\\") && !rest.starts_with("windows\\temp\\"))
        || rest.starts_with("program files\\")
        || rest.starts_with("program files (x86)\\")
}

fn in_public_or_temp(path: &str) -> bool {
    let p = path.to_lowercase();
    p.contains(":\\users\\public\\") || p.contains("\\temp\\") || p.contains(":\\windows \\")
}

fn file_name(path: &str) -> String {
    path.rsplit('\\').next().unwrap_or("").to_lowercase()
}

fn is_script(path: &str) -> bool {
    let n = file_name(path);
    [".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".ps1"].iter().any(|e| n.ends_with(e))
}

// ---- things that start by themselves ----

/// Finds PowerShell options that hide the window or the content. PowerShell accepts any short form,
/// such as "-w h" or "-enc".
fn hidden_powershell(command: &str) -> bool {
    let c = command.to_lowercase();
    if !(c.contains("powershell") || c.contains("pwsh") || c.contains("mshta")) {
        return false;
    }
    if ["downloadstring", "downloadfile", "frombase64string", "invoke-expression", "http://", "https://", "javascript:", "vbscript:"]
        .iter()
        .any(|w| c.contains(w))
    {
        return true;
    }
    let words: Vec<&str> = c.split(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '(' | ')' | ';' | '|' | '&' | '{' | '}')).filter(|w| !w.is_empty()).collect();
    words.iter().enumerate().any(|(i, w)| {
        let Some(option) = w.strip_prefix(['-', '/']) else { return false };
        let (option, joined) = option.split_once(':').unwrap_or((option, ""));
        let next = if joined.is_empty() { words.get(i + 1).copied().unwrap_or("") } else { joined };
        let encoded = option == "ec" || (!option.is_empty() && "encodedcommand".starts_with(option));
        let window = !option.is_empty() && "windowstyle".starts_with(option);
        encoded || (window && (next == "1" || (!next.is_empty() && "hidden".starts_with(next))))
    }) || words.contains(&"iex")
}

/// Judges one entry. None means there is nothing to show.
fn judge_start(e: &Value) -> Option<(Severity, &'static str)> {
    use Severity::{Critical, Warning};
    let file = &e["file"];
    let path = text(file, "path");
    let command = text(e, "command");
    let script = Some(&e["script"]).filter(|s| s.is_object());
    let engine = matches!(
        file_name(path).trim_end_matches(".exe"),
        "powershell" | "pwsh" | "cmd" | "wscript" | "cscript" | "mshta" | "rundll32" | "regsvr32"
    );

    if hidden_powershell(command) {
        return Some((Critical, "লুকানো বা সংকেতে লেখা কমান্ড"));
    }
    if command.to_lowercase().contains(":\\windows \\") {
        return Some((Critical, "নকল Windows ফোল্ডার থেকে চালু হয়"));
    }
    // A script can be the program itself, or the thing a normal Windows program opens.
    let target = if engine { script } else { Some(file) };
    let Some(target) = target else {
        // rundll32 with a bare name loads from System32. A shell with a command inside needs a look.
        let quiet = matches!(file_name(path).trim_end_matches(".exe"), "rundll32" | "regsvr32");
        return (!quiet).then_some((Warning, "একটি কমান্ড নিজে নিজে চলে"));
    };
    let path = text(target, "path");
    if target["exists"] != true {
        // A file that is gone cannot start. On other drives we may only be unable to see it.
        let on_windows_drive = path.to_lowercase().starts_with("c:") || !path.contains('\\');
        return (!on_windows_drive).then_some((Warning, "ফাইলটি দেখা যায়নি"));
    }
    if is_script(path) && in_public_or_temp(path) {
        return Some((Critical, "Public বা Temp ফোল্ডারের স্ক্রিপ্ট নিজে নিজে চলে"));
    }
    if signed(target) || protected(path) {
        return None;
    }
    if target["signature"] == "HashMismatch" {
        return Some((Warning, "স্বাক্ষর করার পর ফাইলটি বদলানো হয়েছে"));
    }
    Some((Warning, if is_script(path) { "স্ক্রিপ্ট নিজে নিজে চলে" } else { "প্রোগ্রামটিতে কোম্পানির স্বাক্ষর নেই" }))
}

fn start_key(e: &Value) -> String {
    let script = if e["script"].is_object() { identity(&e["script"]) } else { String::new() };
    sha256_hex(format!("{}\n{}\n{script}", norm(text(e, "command")), identity(&e["file"])))
}

fn startup(check_id: &str, f: &Value, ctx: &Ctx, always: bool) -> Option<Vec<Item>> {
    let entries = f["entries"].as_array()?;
    let mut items = vec![];
    for e in entries {
        let command = e["command"].as_str()?;
        let judged = judge_start(e).or_else(|| {
            // The Startup folder is rarely used, so everything there is shown unless it is clearly normal.
            let file = &e["file"];
            let normal = signed_by_microsoft(file) || (signed(file) && protected(text(file, "path")));
            (always && file["exists"] == true && !normal).then_some((Severity::Warning, "চালু হওয়ার ফোল্ডারে রাখা আছে"))
        });
        let Some((severity, why)) = judged else { continue };
        let who = Some(text(e, "user")).filter(|u| !u.is_empty()).map(|u| format!(" (ব্যবহারকারী: {u})")).unwrap_or_default();
        let off = if e["enabled"] == false { " এখন বন্ধ আছে।" } else { "" };
        let name = text(e, "name");
        let mut item = Item::new(severity, format!("{why}: {name}{who}। {command}{off}"));
        if check_id == "sec.startup.tasks" && e["enabled"] != false {
            if safe_in_command(name) {
                item.command = Some(Command {
                    text: "এই task বন্ধ করুন".into(),
                    risk: Risk::Changes,
                    command: format!("schtasks /change /tn \"{name}\" /disable"),
                    undo: Some(format!("schtasks /change /tn \"{name}\" /enable")),
                    defender: false,
                });
            } else {
                item.manual = true;
            }
        }
        items.push(ctx.known(check_id, start_key(e), item));
    }
    if f["count"].as_u64()? > entries.len() as u64 {
        items.push(Item::new(Severity::Warning, "তালিকাটি অস্বাভাবিক লম্বা, তাই পুরোটা দেখা যায়নি"));
    }
    if let Some(out) = f["signed_out_users"].as_array().filter(|o| !o.is_empty()) {
        let names: Vec<&str> = out.iter().filter_map(Value::as_str).take(10).collect();
        items.push(Item::new(
            Severity::Fine,
            format!("{} জন লগইন করা ছিলেন না, তাই তাঁদের অংশ দেখা যায়নি: {}", bn(out.len()), names.join(", ")),
        ));
    }
    Some(items)
}

pub fn startup_tasks(f: &Value, ctx: &Ctx) -> RuleResult {
    by_worst(startup("sec.startup.tasks", f, ctx, false)?, "none", "some", "risky")
}
pub fn startup_registry(f: &Value, ctx: &Ctx) -> RuleResult {
    by_worst(startup("sec.startup.registry", f, ctx, false)?, "none", "some", "risky")
}
pub fn startup_folders(f: &Value, ctx: &Ctx) -> RuleResult {
    by_worst(startup("sec.startup.folders", f, ctx, true)?, "none", "some", "risky")
}

// ---- files in hiding places ----

pub fn script_files(f: &Value, ctx: &Ctx) -> RuleResult {
    let files = f["files"].as_array()?;
    let mut items = vec![];
    for x in files {
        let path = x["path"].as_str()?;
        if signed(x) {
            continue;
        }
        let when = parse_utc(text(x, "modified")).map_or(String::new(), |t| format!(" ({})", date_time(t, ctx.utc_offset_minutes)));
        let item = Item::new(Severity::Warning, format!("{path}{when}"));
        items.push(ctx.known("sec.files.scripts", sha256_hex(format!("{}\n{}", norm(path), identity(x))), item));
    }
    let more = f["count"].as_u64()?.saturating_sub(files.len() as u64);
    if more > 0 {
        items.push(Item::new(Severity::Warning, format!("আরও {}টি ফাইল আছে", bn(more))));
    }
    by_worst(items, "none", "some", "started")
}

/// A file in a hiding place is critical when something starts it by itself.
pub fn raise_started(report: &Report, result: RuleResult) -> RuleResult {
    let (_, _, mut items) = result?;
    let started: Vec<String> = report
        .checks
        .iter()
        .filter(|c| c.id.starts_with("sec.startup.") && c.state == State::Ran)
        .flat_map(|c| c.facts["entries"].as_array().into_iter().flatten())
        .map(|e| text(e, "command").to_lowercase())
        .collect();
    let files = report.checks.iter().find(|c| c.id == "sec.files.scripts");
    let paths: Vec<&str> = files.and_then(|c| c.facts["files"].as_array()).into_iter().flatten().map(|x| text(x, "path")).collect();
    for i in items.iter_mut().filter(|i| i.severity == Severity::Warning && i.key.is_some()) {
        let path = paths.iter().filter(|p| i.text.starts_with(**p)).max_by_key(|p| p.len()).map_or(String::new(), |p| p.to_lowercase());
        if !path.is_empty() && started.iter().any(|c| c.contains(&path)) {
            i.severity = Severity::Critical;
            i.text.push_str("। এটি নিজে নিজে চালু হয়।");
        }
    }
    by_worst(items, "none", "some", "started")
}

// ---- the shortcut worm and its coin miner ----

/// "u123456" or "x123456": the names this family gives its services and files.
fn worm_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7 && matches!(b[0], b'u' | b'x') && b[1..].iter().all(u8::is_ascii_digit)
}

pub fn shortcut_worm(f: &Value, ctx: &Ctx) -> RuleResult {
    use Severity::{Critical, Warning};
    let mut items = vec![];
    for s in f["services"].as_array()? {
        let name = text(s, "name");
        let mut item = Item::new(Critical, format!("ভাইরাসের মতো নামের service: {name} {}", text(s, "dll")));
        // Only a name of exactly this shape goes into a command.
        if worm_name(name) {
            item.command = Some(Command {
                text: "Offline scan-এর পরও service-টি থাকলে মুছুন".into(),
                risk: Risk::Danger,
                command: format!("sc.exe stop {name} & sc.exe delete {name}"),
                undo: None,
                defender: false,
            });
        }
        items.push(item);
    }
    if f["fake_windows"].as_bool()? {
        items.push(Item::new(Critical, "নামের শেষে ফাঁকা জায়গাসহ একটি নকল \"C:\\Windows \" ফোল্ডার আছে। হাতে মুছতে যাবেন না, আসল Windows মুছে যেতে পারে।"));
    }
    for p in f["files"].as_array()? {
        items.push(Item::new(Critical, format!("কয়েন মাইনারের চেনা ফাইল: {}", p.as_str()?)));
    }
    for d in f["drives"].as_array()? {
        let drive = text(d, "drive");
        let (links, miner) = (d["bad_shortcuts"].as_array()?, d["miner_files"].as_array()?);
        if !links.is_empty() || !miner.is_empty() {
            let names: Vec<&str> = links.iter().chain(miner).filter_map(Value::as_str).take(5).collect();
            let mut item = Item::new(Critical, format!("{drive} পেনড্রাইভে ভাইরাসের লক্ষণ: {}", names.join("; ")));
            item.kind = "usb";
            items.push(item);
        } else if d["read"] != true {
            items.push(Item::new(Severity::Unknown, format!("{drive} পেনড্রাইভটি পড়া যায়নি")));
        }
    }
    // One weak sign is a warning. Two different ones together are not a coincidence.
    let mut weak = vec![];
    for p in f["processes"].as_array()? {
        let command = text(p, "command");
        let script = if p["script"].is_object() { identity(&p["script"]) } else { String::new() };
        let item = Item::new(Warning, format!("এখন চলছে: {} {command}", text(p, "name")));
        weak.push(ctx.known("sec.shortcut_worm", sha256_hex(format!("{}\n{script}", norm(command))), item));
    }
    if f["tor_port"].as_bool()? {
        weak.push(ctx.known("sec.shortcut_worm", "tor-port".into(), Item::new(Warning, "Tor নেটওয়ার্কের পোর্ট (9050) খোলা আছে")));
    }
    let script_runs = weak.iter().any(|i| i.severity == Warning && i.key.as_deref() != Some("tor-port"));
    let tor = weak.iter().any(|i| i.severity == Warning && i.key.as_deref() == Some("tor-port"));
    if script_runs && tor {
        for i in weak.iter_mut().filter(|i| i.severity == Warning) {
            i.severity = Critical;
        }
    }
    items.extend(weak);
    // Without enough rights most services cannot be looked into. Then "nothing found" means nothing.
    let blind = f["unread_services"].as_u64()? > 20 || items.iter().any(|i| i.severity == Severity::Unknown);
    if blind && !items.iter().any(|i| i.severity >= Warning) {
        return None;
    }
    by_worst(items, "none", "weak", "found")
}

// ---- the rest ----

pub fn signatures(f: &Value, ctx: &Ctx) -> RuleResult {
    let age = f["age_days"].as_i64()?;
    let items = vec![Item::new(
        Severity::Fine,
        // Defender answers 65535 when it has no list at all.
        if age > 10_000 { "ভাইরাসের কোনো তালিকা নেই".into() } else { format!("তালিকার বয়স {} দিন", bn(age)) },
    )];
    Some(if age > ctx.limits.signature_critical_days {
        ("very_old", Severity::Critical, items)
    } else if age > ctx.limits.signature_warning_days {
        ("old", Severity::Warning, items)
    } else {
        ("fresh", Severity::Fine, items)
    })
}

pub fn remote_tools(f: &Value, ctx: &Ctx) -> RuleResult {
    let mut items = vec![];
    for t in f["tools"].as_array()? {
        let name = t["name"].as_str()?;
        let running = if t["running"] == true { "এখন চলছে" } else { "ইনস্টল আছে, এখন চলছে না" };
        let who = if signed(&t["file"]) { format!(", কোম্পানি: {}", signer_name(&t["file"])) } else { String::new() };
        let mut item = Item::new(Severity::Warning, format!("{name}: {running}{who}"));
        // The owner manages every PC with MeshCentral. A second agent would be someone else's.
        if name == "MeshCentral agent" {
            if t["services"].as_u64().unwrap_or(0) <= 1 {
                item.severity = Severity::Fine;
            } else {
                item.text = format!("{name}: একটির বেশি পাওয়া গেছে");
            }
        }
        // A tool that is only installed has no file to look at, so its name must do.
        let id = if t["file"].is_object() { identity(&t["file"]) } else { "installed".into() };
        items.push(ctx.known("sec.remote_tools", format!("{name}|{id}|{}", t["services"]), item));
    }
    if f["rdp"].as_bool()? {
        let mut item = Item::new(Severity::Warning, "Windows Remote Desktop (RDP) চালু আছে");
        item.kind = "rdp";
        items.push(ctx.known("sec.remote_tools", "rdp".into(), item));
    }
    by_worst(items, "none", "some", "some")
}

pub fn admins(f: &Value, ctx: &Ctx) -> RuleResult {
    let members = f["members"].as_array().filter(|m| !m.is_empty())?;
    let mut items = vec![];
    for m in members {
        let (name, sid) = (m["name"].as_str()?, m["sid"].as_str()?);
        let local = m["local"].as_bool()?;
        if !m["enabled"].as_bool()? {
            items.push(Item::new(Severity::Fine, format!("{name}: account বন্ধ আছে")));
            continue;
        }
        let what = if name.starts_with("S-1-12-1-") {
            " (Microsoft Entra ID-র role বা account)"
        } else if name.starts_with("S-1-") {
            " (নাম পাওয়া যায়নি, হয়তো মুছে ফেলা account)"
        } else {
            ""
        };
        // A local account has another number on every PC, so its name is used. Others have one number everywhere.
        let key = if local { format!("local:{}", file_name(name)) } else { sid.to_string() };
        items.push(ctx.known("sec.admins", key, Item::new(Severity::Warning, format!("{name}{what}"))));
    }
    by_worst(items, "known", "unknown_admin", "unknown_admin")
}

pub fn hardening(f: &Value, ctx: &Ctx) -> RuleResult {
    use Severity::{Critical, Fine, Warning};
    let mut items = vec![];
    let mut add = |kind: &'static str, bad: bool, severity: Severity, wrong: String, right: &str| {
        let mut item = Item::new(if bad { severity } else { Fine }, if bad { wrong } else { right.to_string() });
        if bad {
            item.kind = kind;
            item = ctx.known("sec.hardening", kind.to_string(), item);
        }
        items.push(item);
    };
    let profiles = f["firewall"].as_array().filter(|p| !p.is_empty())?;
    let mut off = vec![];
    for p in profiles {
        if !p["enabled"].as_bool()? {
            off.push(text(p, "profile"));
        }
    }
    add("firewall", !off.is_empty(), Critical, format!("Firewall বন্ধ: {}", off.join(", ")), "Firewall চালু আছে");
    // Windows treats a missing value as on for UAC and for script files.
    add("uac", f["uac"].as_i64() == Some(0), Critical, "UAC বন্ধ। যেকোনো প্রোগ্রাম না জিজ্ঞেস করেই admin হতে পারে".into(), "UAC চালু আছে");
    add("autorun", f["autorun"].as_i64() != Some(255), Warning, "পেনড্রাইভের AutoRun পুরোপুরি বন্ধ করা নেই".into(), "AutoRun বন্ধ আছে");
    add("wsh", !matches!(f["wsh"].as_i64(), Some(0)) && f["wsh"].as_str() != Some("0"), Warning, "VBS ও JS স্ক্রিপ্ট চলতে পারে। শর্টকাট ভাইরাস এগুলোই ব্যবহার করে".into(), "VBS ও JS স্ক্রিপ্ট বন্ধ আছে");
    add("smb1", f["smb1"].as_bool()?, Warning, "পুরোনো ফাইল শেয়ারিং (SMB1) চালু আছে".into(), "SMB1 বন্ধ আছে");
    by_worst(items, "good", "weak", "off")
}

#[cfg(test)]
mod tests {
    use super::super::{Rule, evaluate};
    use super::*;
    use crate::{approvals::Approvals, config::Thresholds};
    use serde_json::json;

    fn full(rule: Rule, facts: &Value, approvals: &Approvals) -> RuleResult {
        let limits = Thresholds::default();
        rule(facts, &Ctx { now: 1_798_700_000, utc_offset_minutes: 360, limits: &limits, approvals })
    }
    fn run(rule: Rule, facts: Value) -> Option<(&'static str, Severity)> {
        full(rule, &facts, &Approvals::default()).map(|(v, s, _)| (v, s))
    }
    fn ms(path: &str) -> Value {
        json!({"path": path, "exists": true, "signature": "Valid", "signer": "CN=Microsoft Windows, O=Microsoft Corporation, C=US"})
    }
    fn plain(path: &str) -> Value {
        json!({"path": path, "exists": true, "signature": "NotSigned", "signer": null, "sha256": "aa"})
    }
    fn entry(command: &str, file: Value, script: Value) -> Value {
        json!({"count": 1, "entries": [{"name": "x", "user": "", "command": command, "file": file, "script": script}]})
    }
    const PS: &str = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";

    #[test]
    fn hidden_powershell_forms() {
        for bad in ["-enc AAAA", "-e AAAA", "-EncodedCommand AAAA", "-ec AA", "-w hidden -File a.ps1", "-WindowStyle Hidden", "-win h x", "-w 1 x", "/w hidden", "-w:hidden", "-c \"iex (x)\"", "-c IEX(x)", "-c (New-Object Net.WebClient).DownloadString('x')", "-c irm https://x"] {
            assert!(hidden_powershell(&format!("powershell.exe {bad}")), "{bad}");
        }
        for ok in ["-ExecutionPolicy Bypass -File a.ps1", "-ep bypass -File a.ps1", "-NoProfile -File C:\\a\\w.ps1", "-ex bypass", "-File \"C:\\e\\h.ps1\" -Weekly"] {
            assert!(!hidden_powershell(&format!("powershell.exe {ok}")), "{ok}");
        }
        assert!(!hidden_powershell("app.exe -e hidden https://x"), "only for script engines");
    }

    #[test]
    fn startup_rule() {
        let t = |c: &str, f: Value, s: Value| run(startup_tasks, entry(c, f, s)).unwrap();
        assert_eq!(run(startup_tasks, json!({"count": 0, "entries": []})), Some(("none", Severity::Fine)));
        let one_drive = "C:\\Users\\a\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe";
        assert_eq!(t(one_drive, ms(one_drive), Value::Null).1, Severity::Fine);
        // The name alone is not enough.
        assert_eq!(t(one_drive, plain(one_drive), Value::Null), ("some", Severity::Warning));
        assert_eq!(t(&format!("{PS} -w hidden -enc AA"), ms(PS), Value::Null), ("risky", Severity::Critical));
        let ws = "C:\\Windows\\System32\\wscript.exe";
        let public = "C:\\Users\\Public\\a.vbs";
        assert_eq!(t(&format!("{ws} {public}"), ms(ws), plain(public)).1, Severity::Critical);
        let own = "D:\\Scripts\\backup.bat";
        assert_eq!(t(own, plain(own), Value::Null).1, Severity::Warning);
        let safe = "C:\\Program Files\\App\\b.vbs";
        assert_eq!(t(&format!("{ws} {safe}"), ms(ws), plain(safe)).1, Severity::Fine);
        assert_eq!(t("C:\\gone.exe", json!({"path": "C:\\gone.exe", "exists": false}), Value::Null).1, Severity::Fine);
        assert_eq!(t("Z:\\x.exe", json!({"path": "Z:\\x.exe", "exists": false}), Value::Null).1, Severity::Warning);
        assert_eq!(t("C:\\Windows \\System32\\printui.exe", ms("C:\\Windows \\System32\\printui.exe"), Value::Null).1, Severity::Critical);
        assert_eq!(run(startup_registry, json!({"entries": []})), None);
        assert_eq!(run(startup_folders, entry("D:\\a.exe", plain("D:\\a.exe"), Value::Null)).unwrap().1, Severity::Warning);
    }

    #[test]
    fn approval_ends_when_the_file_changes() {
        let facts = entry("D:\\S\\b.bat", plain("D:\\S\\b.bat"), Value::Null);
        let (_, _, items) = full(startup_tasks, &facts, &Approvals::default()).unwrap();
        let key = items[0].key.clone().unwrap();
        let known = Approvals::new([("sec.startup.tasks".to_string(), key, "backup".to_string())]);
        let (v, s, items) = full(startup_tasks, &facts, &known).unwrap();
        assert_eq!((v, s, items[0].approved.as_deref()), ("none", Severity::Fine, Some("backup")));
        let mut changed = facts.clone();
        changed["entries"][0]["file"]["sha256"] = "bb".into();
        assert_eq!(full(startup_tasks, &changed, &known).unwrap().1, Severity::Warning);
        let mut other = facts.clone();
        other["entries"][0]["command"] = "D:\\S\\b.bat /evil".into();
        assert_eq!(full(startup_tasks, &other, &known).unwrap().1, Severity::Warning);
        // The same approval must not count for another check.
        assert_eq!(full(startup_registry, &facts, &known).unwrap().1, Severity::Warning);
    }

    #[test]
    fn task_command_only_for_safe_names() {
        for (name, ok) in [("\\Office Backup", true), ("\\a\" & calc & \"", false), ("\\a%PATH%", false), ("\\কাজ", false)] {
            let mut f = entry("D:\\b.bat", plain("D:\\b.bat"), Value::Null);
            f["entries"][0]["name"] = name.into();
            let (_, _, items) = full(startup_tasks, &f, &Approvals::default()).unwrap();
            assert_eq!((items[0].command.is_some(), items[0].manual), (ok, !ok), "{name}");
        }
    }

    #[test]
    fn approval_fits_other_users() {
        assert_eq!(norm("C:\\Users\\Karim\\AppData\\a.exe"), norm("c:/users/Rahim/appdata/A.EXE"));
        assert_ne!(norm("C:\\Users\\Public\\a.exe"), norm("C:\\Users\\Rahim\\a.exe"));
    }

    #[test]
    fn worm_rule() {
        let base = json!({"services": [], "unread_services": 0, "fake_windows": false, "files": [], "processes": [], "tor_port": false, "drives": []});
        let with = |k: &str, v: Value| {
            let mut f = base.clone();
            f[k] = v;
            f
        };
        assert_eq!(run(shortcut_worm, base.clone()), Some(("none", Severity::Fine)));
        assert_eq!(run(shortcut_worm, with("services", json!([{"name": "u123456"}]))), Some(("found", Severity::Critical)));
        assert_eq!(run(shortcut_worm, with("fake_windows", true.into())), Some(("found", Severity::Critical)));
        assert_eq!(run(shortcut_worm, with("files", json!(["C:\\Windows\\System32\\svcinsty64.exe"]))), Some(("found", Severity::Critical)));
        let usb = |l: Value, read: bool| with("drives", json!([{"drive": "E:", "bad_shortcuts": l, "miner_files": [], "read": read}]));
        assert_eq!(run(shortcut_worm, usb(json!(["USB Drive.lnk"]), true)), Some(("found", Severity::Critical)));
        assert_eq!(run(shortcut_worm, usb(json!([]), true)), Some(("none", Severity::Fine)));
        assert_eq!(run(shortcut_worm, usb(json!([]), false)), None, "an unread drive is not a clean drive");
        assert_eq!(run(shortcut_worm, with("unread_services", 300.into())), None);
        let mut f = with("processes", json!([{"name": "wscript.exe", "command": "wscript a.vbs", "script": null}]));
        assert_eq!(run(shortcut_worm, f.clone()), Some(("weak", Severity::Warning)));
        f["tor_port"] = true.into();
        assert_eq!(run(shortcut_worm, f), Some(("found", Severity::Critical)));
        assert_eq!(run(shortcut_worm, json!({})), None);
    }

    #[test]
    fn worm_service_command_is_safe() {
        for (name, ok) in [("u123456", true), ("x000001", true), ("u123456 & calc", false), ("u12345", false), ("U123456", false), ("u12345६", false)] {
            let f = json!({"services": [{"name": name}], "unread_services": 0, "fake_windows": false, "files": [], "processes": [], "tor_port": false, "drives": []});
            let (_, _, items) = full(shortcut_worm, &f, &Approvals::default()).unwrap();
            assert_eq!(items[0].command.is_some(), ok, "{name}");
            assert!(items[0].key.is_none(), "cannot be approved");
        }
    }

    #[test]
    fn files_rule_and_link_to_startup() {
        let files = json!({"count": 2, "files": [plain("C:\\Users\\Public\\a.vbs"), ms("C:\\Users\\Public\\ok.exe")]});
        assert_eq!(run(script_files, files.clone()), Some(("some", Severity::Warning)));
        assert_eq!(run(script_files, json!({"count": 0, "files": []})), Some(("none", Severity::Fine)));
        assert_eq!(run(script_files, json!({})), None);
        let ws = "C:\\Windows\\System32\\wscript.exe";
        let report: Report = serde_json::from_value(json!({
            "schema": 1, "report_id": "", "device_id": "", "hostname": "PC", "kind": "quick", "is_admin": true,
            "checks": [
                {"id": "sec.files.scripts", "state": "ran", "facts": files},
                {"id": "sec.startup.registry", "state": "ran", "facts": entry(&format!("{ws} C:\\Users\\Public\\A.vbs"), ms(ws), plain("C:\\Users\\Public\\A.vbs"))}
            ]
        }))
        .unwrap();
        let (limits, approvals) = (Thresholds::default(), Approvals::default());
        let e = evaluate(&report, &Ctx { now: 0, utc_offset_minutes: 0, limits: &limits, approvals: &approvals });
        let f = e.findings.iter().find(|f| f.check_id == "sec.files.scripts").unwrap();
        assert_eq!((f.variant, f.severity), ("started", Severity::Critical));
    }

    #[test]
    fn signature_age_rule() {
        let f = |d: i64| run(signatures, json!({"age_days": d})).unwrap().1;
        assert_eq!((f(0), f(3), f(4), f(14), f(15), f(65535)), (Severity::Fine, Severity::Fine, Severity::Warning, Severity::Warning, Severity::Critical, Severity::Critical));
        assert_eq!(run(signatures, json!({})), None);
    }

    #[test]
    fn remote_tool_rule() {
        let tool = |n: &str, services: u32| json!({"tools": [{"name": n, "running": true, "services": services, "file": ms("C:\\a.exe")}], "rdp": false});
        assert_eq!(run(remote_tools, json!({"tools": [], "rdp": false})), Some(("none", Severity::Fine)));
        assert_eq!(run(remote_tools, json!({"tools": [], "rdp": true})), Some(("some", Severity::Warning)));
        assert_eq!(run(remote_tools, tool("AnyDesk", 1)).unwrap().1, Severity::Warning);
        assert_eq!(run(remote_tools, tool("MeshCentral agent", 1)).unwrap().1, Severity::Fine);
        assert_eq!(run(remote_tools, tool("MeshCentral agent", 2)).unwrap().1, Severity::Warning);
        assert_eq!(run(remote_tools, json!({"tools": []})), None);
    }

    #[test]
    fn admin_rule() {
        let m = |name: &str, sid: &str, local: bool, enabled: bool| json!({"name": name, "sid": sid, "local": local, "enabled": enabled});
        let off = json!({"members": [m("PC\\Administrator", "S-1-5-21-1-500", true, false)]});
        assert_eq!(run(admins, off), Some(("known", Severity::Fine)));
        let on = json!({"members": [m("PC-9\\IT-Admin", "S-1-5-21-1-1001", true, true)]});
        assert_eq!(run(admins, on.clone()), Some(("unknown_admin", Severity::Warning)));
        let known = Approvals::new([("sec.admins".to_string(), "local:it-admin".to_string(), "me".to_string())]);
        assert_eq!(full(admins, &on, &known).unwrap().1, Severity::Fine);
        assert_eq!(run(admins, json!({"members": []})), None);
    }

    #[test]
    fn hardening_rule() {
        let f = |on: bool, uac: Value, autorun: Value, wsh: Value, smb1: bool| {
            run(hardening, json!({"firewall": [{"profile": "Public", "enabled": on}], "uac": uac, "autorun": autorun, "wsh": wsh, "smb1": smb1}))
        };
        assert_eq!(f(true, json!(1), json!(255), json!(0), false), Some(("good", Severity::Fine)));
        assert_eq!(f(false, json!(1), json!(255), json!(0), false), Some(("off", Severity::Critical)));
        assert_eq!(f(true, json!(0), json!(255), json!(0), false), Some(("off", Severity::Critical)));
        assert_eq!(f(true, Value::Null, Value::Null, Value::Null, false), Some(("weak", Severity::Warning)));
        assert_eq!(f(true, json!(1), json!(255), json!(0), true), Some(("weak", Severity::Warning)));
        assert_eq!(run(hardening, json!({"firewall": []})), None);
    }
}
