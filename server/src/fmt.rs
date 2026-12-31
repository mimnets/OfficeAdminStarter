//! Small helpers that turn numbers and times into Bangla text.

use time::{OffsetDateTime, UtcOffset};

pub fn bn(value: impl std::fmt::Display) -> String {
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
        Ok(t) => {
            let t = t.to_offset(offset);
            bn(format!(
                "{:02}/{:02}/{}, {:02}:{:02}",
                t.day(),
                u8::from(t.month()),
                t.year(),
                t.hour(),
                t.minute()
            ))
        }
        Err(_) => "অজানা সময়".into(),
    }
}

pub fn ago(unix: i64, now: i64) -> String {
    let s = (now - unix).max(0);
    match s {
        0..=89 => "এইমাত্র".into(),
        90..=3599 => format!("{} মিনিট আগে", bn(s / 60)),
        3600..=86399 => format!("{} ঘণ্টা আগে", bn(s / 3600)),
        _ => format!("{} দিন আগে", bn(s / 86400)),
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
        assert_eq!(bn(4075), "৪০৭৫");
        assert_eq!(bn("C: 1.5"), "C: ১.৫");
        let t = parse_utc("2026-12-31T07:03:17Z").unwrap();
        assert_eq!(date_time(t, 360), "৩১/১২/২০২৬, ১৩:০৩");
        assert_eq!(ago(t, t + 10), "এইমাত্র");
        assert_eq!(ago(t, t + 86400 * 3), "৩ দিন আগে");
        assert_eq!(parse_utc("yesterday"), None);
    }
}
