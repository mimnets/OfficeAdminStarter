//! All guide text comes from content/guides.bn.toml and its English copy, guides.en.toml.

use std::collections::HashMap;

use serde::Deserialize;

use crate::lang::{self, t};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    /// Changes nothing.
    Safe,
    /// Changes a setting. Must have an undo command.
    Changes,
    /// Restarts the PC or moves files. The page asks for a confirmation before Copy.
    Danger,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub text: String,
    pub risk: Risk,
    pub command: String,
    pub undo: Option<String>,
    /// Works only while Microsoft Defender is the active antivirus.
    #[serde(default)]
    pub defender: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guide {
    pub title: String,
    pub meaning: String,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub commands: Vec<Command>,
    #[serde(default)]
    pub confirm: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckText {
    name: String,
    group: String,
    /// Commands for one kind of item, such as "firewall".
    #[serde(default)]
    item_commands: HashMap<String, Vec<Command>>,
    results: HashMap<String, Guide>,
}

/// Both languages. The methods answer in the language of the page being made.
#[derive(Debug)]
pub struct Guides {
    bn: Book,
    en: Book,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    /// Used for every check that could not be done.
    unknown: Guide,
    /// Used for a check this server does not know yet.
    new: Guide,
    checks: HashMap<String, CheckText>,
}

impl Guides {
    pub fn load() -> Self {
        let read = |text| toml::from_str(text).expect("the guides are tested before every release");
        Self { bn: read(include_str!("../content/guides.bn.toml")), en: read(include_str!("../content/guides.en.toml")) }
    }

    fn book(&self) -> &Book {
        if lang::en() { &self.en } else { &self.bn }
    }

    pub fn get(&self, check_id: &str, variant: &str) -> &Guide {
        self.book().checks.get(check_id).and_then(|c| c.results.get(variant)).unwrap_or(match variant {
            "new" => &self.book().new,
            _ => &self.book().unknown,
        })
    }

    pub fn name<'a>(&'a self, check_id: &'a str) -> &'a str {
        self.book().checks.get(check_id).map_or(check_id, |c| &c.name)
    }

    pub fn group(&self, check_id: &str) -> &str {
        self.book().checks.get(check_id).map_or(t("অন্যান্য", "Other"), |c| &c.group)
    }

    pub fn item_commands(&self, check_id: &str, kind: &str) -> &[Command] {
        self.book().checks.get(check_id).and_then(|c| c.item_commands.get(kind)).map_or(&[], Vec::as_slice)
    }

}

impl Book {
    /// Every fixed command.
    #[cfg(test)]
    fn commands(&self) -> impl Iterator<Item = &Command> {
        self.checks
            .values()
            .flat_map(|c| c.results.values())
            .chain([&self.unknown, &self.new])
            .flat_map(|g| &g.commands)
            .chain(self.checks.values().flat_map(|c| c.item_commands.values().flatten()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_result_has_a_guide() {
        let g = Guides::load().bn;
        for (id, variants) in [
            ("sec.defender.realtime", vec!["on", "off", "other"]),
            ("sec.defender.threats", vec!["none", "blocked", "failed", "active", "executed"]),
            ("sec.defender.exclusions", vec!["none", "some", "risky"]),
            ("sys.disk_space", vec!["ok", "low", "full"]),
            ("sec.defender.signatures", vec!["fresh", "old", "very_old"]),
            ("sec.shortcut_worm", vec!["none", "weak", "found"]),
            ("sec.startup.tasks", vec!["none", "some", "risky"]),
            ("sec.startup.registry", vec!["none", "some", "risky"]),
            ("sec.startup.folders", vec!["none", "some", "risky"]),
            ("sec.files.scripts", vec!["none", "some", "started"]),
            ("sec.remote_tools", vec!["none", "some"]),
            ("sec.admins", vec!["known", "unknown_admin"]),
            ("sec.hardening", vec!["good", "weak", "off"]),
        ] {
            let c = g.checks.get(id).unwrap_or_else(|| panic!("no text for {id}"));
            for v in &variants {
                assert!(c.results.contains_key(*v), "no text for {id} / {v}");
            }
            assert_eq!(c.results.len(), variants.len(), "unused text in {id}");
        }
        assert_eq!(g.checks.len(), crate::rules::RULES.len());
    }

    #[test]
    fn commands_are_one_ascii_line_with_an_undo() {
        let g = Guides::load().bn;
        assert!(g.commands().count() > 0);
        for c in g.commands() {
            for line in std::iter::once(&c.command).chain(&c.undo) {
                assert!(line.bytes().all(|b| (b' '..=b'~').contains(&b)), "{line}");
                assert_eq!(line.matches('"').count() % 2, 0, "{line}");
            }
            assert_eq!(c.risk == Risk::Changes, c.undo.is_some(), "undo is for settings: {}", c.command);
        }
    }

    #[test]
    fn items_have_their_commands() {
        let g = Guides::load();
        for kind in ["firewall", "uac", "autorun", "wsh", "smb1"] {
            assert!(!g.item_commands("sec.hardening", kind).is_empty(), "{kind}");
        }
        assert!(!g.item_commands("sec.remote_tools", "rdp").is_empty());
        assert!(!g.item_commands("sec.shortcut_worm", "usb").is_empty());
    }

    #[test]
    fn wording_rules() {
        let text = include_str!("../content/guides.bn.toml");
        let english = include_str!("../content/guides.en.toml").to_lowercase();
        for banned in ["no virus", "virus-free", "definitely"] {
            assert!(!english.contains(banned), "{banned}");
        }
        for banned in ["ভাইরাস নেই", "নিশ্চিত ভাইরাস"] {
            assert!(!text.contains(banned), "{banned}");
        }
    }

    /// The two files may differ only in words, never in commands or structure.
    #[test]
    fn both_languages_match() {
        fn same(place: &str, a: &[Command], b: &[Command]) {
            let bare = |c: &Command| (c.risk, c.command.clone(), c.undo.clone(), c.defender);
            assert_eq!(a.iter().map(bare).collect::<Vec<_>>(), b.iter().map(bare).collect::<Vec<_>>(), "{place}");
        }
        fn compare(place: &str, a: &Guide, b: &Guide) {
            same(place, &a.commands, &b.commands);
            let shape = |g: &Guide| (g.steps.len(), g.warnings.len(), g.why.is_empty(), g.confirm.is_empty());
            assert_eq!(shape(a), shape(b), "{place}");
        }
        let Guides { bn, en } = Guides::load();
        compare("unknown", &bn.unknown, &en.unknown);
        compare("new", &bn.new, &en.new);
        assert_eq!(bn.checks.len(), en.checks.len());
        for (id, a) in &bn.checks {
            let b = &en.checks[id];
            assert_eq!((a.results.len(), a.item_commands.len()), (b.results.len(), b.item_commands.len()), "{id}");
            for (variant, guide) in &a.results {
                compare(&format!("{id} / {variant}"), guide, &b.results[variant]);
            }
            for (kind, commands) in &a.item_commands {
                same(&format!("{id} / {kind}"), commands, &b.item_commands[kind]);
            }
        }
        let bangla = |c: char| ('\u{0980}'..='\u{09FF}').contains(&c);
        assert!(!include_str!("../content/guides.en.toml").contains(bangla));
    }
}
