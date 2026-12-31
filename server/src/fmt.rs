//! Small helpers that turn numbers and times into text in the chosen language.

use crate::{lang::{self, t}, tf};
use time::{OffsetDateTime, UtcOffset};

/// Bangla digits on a Bangla page, normal digits on an English one.
pub fn num(value: impl std::fmt::Display) -> String {
    if lang::en() {
        return value.to_string();
    }
    value
        .to_string()
        .chars()
        .map(|c| match c.to_digit(10) {
            Some(d) if c.is_ascii_digit() => char::from_u32(0x09E6 + d).unwrap_or(c),
            _ => c,
        })
        .collect()
}

pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// "৩১/১২/২০২৬, ১৪:০৩" in the configured time zone.
pub fn date_time(unix: i64, offset_minutes: i32) -> String {
    let offset = UtcOffset::from_whole_seconds(offset_minutes * 60).unwrap_or(UtcOffset::UTC);
    match OffsetDateTime::from_unix_timestamp(unix) {
        Ok(utc) => {
            let t = utc.to_offset(offset);
            num(format!(
                "{:02}/{:02}/{}, {:02}:{:02}",
                t.day(),
                u8::from(t.month()),
                t.year(),
                t.hour(),
                t.minute()
            ))
        }
        Err(_) => t("অজানা সময়", "unknown time").into(),
    }
}

pub fn ago(unix: i64, now: i64) -> String {
    let s = (now - unix).max(0);
    match s {
        0..=89 => t("এইমাত্র", "just now").into(),
        90..=3599 => tf!("{} মিনিট আগে", "{} min ago", num(s / 60)),
        3600..=86399 => tf!("{} ঘণ্টা আগে", "{} h ago", num(s / 3600)),
        86400..=172799 => t("১ দিন আগে", "1 day ago").into(),
        _ => tf!("{} দিন আগে", "{} days ago", num(s / 86400)),
    }
}

/// Reads "2026-12-31T07:03:17Z".
pub fn parse_utc(s: &str) -> Option<i64> {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bangla_text() {
        assert_eq!(num(4075), "৪০৭৫");
        assert_eq!(num("C: 1.5"), "C: ১.৫");
        let t = parse_utc("2026-12-31T07:03:17Z").unwrap();
        assert_eq!(date_time(t, 360), "৩১/১২/২০২৬, ১৩:০৩");
        assert_eq!(ago(t, t + 10), "এইমাত্র");
        assert_eq!(ago(t, t + 86400 * 3), "৩ দিন আগে");
        assert_eq!(parse_utc("yesterday"), None);
    }

    #[tokio::test]
    async fn english_text() {
        lang::scope(lang::Lang::En, "/".into(), async {
            assert_eq!(num(4075), "4075");
            assert_eq!(date_time(1_798_700_597, 360), "31/12/2026, 13:03");
            assert_eq!((ago(0, 86400), ago(0, 86400 * 3)), ("1 day ago".to_string(), "3 days ago".to_string()));
        })
        .await;
    }
}
