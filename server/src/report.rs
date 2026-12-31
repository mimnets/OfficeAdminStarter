//! The report format. Everything here comes from a PC that may be infected, so nothing is trusted.

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_CHECKS: usize = 100;
const MAX_SOFTWARE: usize = 3000;
const MAX_NODES: usize = 50_000;
const MAX_STRING: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub report_id: String,
    pub device_id: String,
    pub hostname: String,
    #[serde(default)]
    pub collector_version: String,
    #[serde(default)]
    pub started_at: String,
    #[serde(default)]
    pub finished_at: String,
    pub kind: String,
    pub is_admin: bool,
    #[serde(default)]
    pub os: Os,
    pub checks: Vec<Check>,
    #[serde(default)]
    pub software: Vec<Software>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Os {
    pub caption: String,
    pub build: String,
    pub arch: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ran,
    Failed,
    Timeout,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub state: State,
    #[serde(default)]
    pub ms: u64,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub facts: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Software {
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub scope: Option<String>,
}

impl Report {
    /// Parses and cleans a report. The error text is safe to send back.
    pub fn from_untrusted(body: &[u8]) -> Result<Self, &'static str> {
        let mut value: Value = serde_json::from_slice(body).map_err(|_| "not valid JSON")?;
        let mut nodes = 0;
        clean_value(&mut value, &mut nodes);
        if nodes > MAX_NODES {
            return Err("too many values");
        }
        let r: Report = serde_json::from_value(value).map_err(|_| "unexpected format")?;
        if r.schema != 1 {
            return Err("unknown schema");
        }
        if !is_uuid(&r.report_id) || !is_uuid(&r.device_id) {
            return Err("bad id");
        }
        // The deep scan arrives in stage 4. Until then a report that claims it is refused,
        // because it would hide the quick checks.
        if r.kind != "quick" {
            return Err("unknown kind");
        }
        if !valid_hostname(&r.hostname) {
            return Err("bad hostname");
        }
        if r.checks.len() > MAX_CHECKS || r.software.len() > MAX_SOFTWARE {
            return Err("too many items");
        }
        let mut seen = std::collections::HashSet::new();
        for c in &r.checks {
            let ok = !c.id.is_empty()
                && c.id.len() <= 64
                && c.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._".contains(&b));
            if !ok || !seen.insert(c.id.as_str()) {
                return Err("bad check id");
            }
        }
        Ok(r)
    }
}

pub fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

pub fn valid_hostname(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= 63 && s == clean(s)
}

/// Removes characters that can hide or reorder text on screen, and cuts very long strings.
/// The replacement character also stops the value from being used inside a command.
pub fn clean(s: &str) -> String {
    let mut out: String = s
        .chars()
        .take(MAX_STRING)
        .map(|c| match c {
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' => '\u{FFFD}',
            c if c.is_control() => '\u{FFFD}',
            c => c,
        })
        .collect();
    if s.chars().nth(MAX_STRING).is_some() {
        out.push('…');
    }
    out
}

fn clean_value(v: &mut Value, nodes: &mut usize) {
    *nodes += 1;
    match v {
        Value::String(s) => *s = clean(s),
        Value::Array(a) => a.iter_mut().for_each(|x| clean_value(x, nodes)),
        Value::Object(o) => {
            let old = std::mem::take(o);
            for (k, mut x) in old {
                clean_value(&mut x, nodes);
                o.insert(clean(&k), x);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(edit: impl Fn(&mut Value)) -> Vec<u8> {
        let mut v = serde_json::json!({
            "schema": 1,
            "report_id": "0b7a1f6e-52c5-4a53-9c43-1c2f8e6a7b10",
            "device_id": "1b7a1f6e-52c5-4a53-9c43-1c2f8e6a7b10",
            "hostname": "PC-07", "kind": "quick", "is_admin": true,
            "checks": [{"id": "sys.disk_space", "state": "ran", "facts": {"drives": []}}]
        });
        edit(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn accepts_and_cleans() {
        let r = Report::from_untrusted(&body(|v| v["checks"][0]["facts"]["p"] = "a\u{202E}b\n".into())).unwrap();
        assert_eq!(r.checks[0].facts["p"], "a\u{FFFD}b\u{FFFD}");
        // Joiners are part of normal Bangla spelling.
        assert_eq!(clean("র‍্যাম"), "র‍্যাম");
    }

    #[test]
    fn refuses_bad_reports() {
        assert!(Report::from_untrusted(b"{").is_err());
        assert!(Report::from_untrusted(b"[]").is_err());
        assert!(Report::from_untrusted(&body(|v| v["schema"] = 2.into())).is_err());
        assert!(Report::from_untrusted(&body(|v| v["report_id"] = "../../x".into())).is_err());
        assert!(Report::from_untrusted(&body(|v| v["hostname"] = "".into())).is_err());
        assert!(Report::from_untrusted(&body(|v| v["checks"][0]["id"] = "a b".into())).is_err());
        assert!(Report::from_untrusted(&body(|v| v["checks"][0]["state"] = "fine".into())).is_err());
        assert!(
            Report::from_untrusted(&body(|v| {
                let c = v["checks"][0].clone();
                v["checks"].as_array_mut().unwrap().push(c);
            }))
            .is_err(),
            "the same check twice"
        );
        assert!(Report::from_untrusted(&body(|v| v["x"] = vec![0; MAX_NODES].into())).is_err());
    }

    #[test]
    fn long_strings_are_cut() {
        assert_eq!(clean(&"ক".repeat(5000)).chars().count(), MAX_STRING + 1);
    }
}
