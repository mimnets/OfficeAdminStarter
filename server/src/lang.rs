//! Bangla or English. The guard in lib.rs reads the language cookie and sets it for one request,
//! so rules, guides and templates only need `t` and `tf!`. Bangla is the default everywhere.

use std::future::Future;

pub const COOKIE: &str = "__Host-lang";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Bn,
    En,
}

impl Lang {
    pub fn from_code(code: Option<&str>) -> Self {
        if code == Some("en") { Self::En } else { Self::Bn }
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Bn => "bn",
            Self::En => "en",
        }
    }
}

tokio::task_local! {
    static PAGE: (Lang, String);
}

/// Runs one request in a language. `back` is the page the language buttons return to.
pub async fn scope<F: Future>(lang: Lang, back: String, work: F) -> F::Output {
    PAGE.scope((lang, back), work).await
}

pub fn current() -> Lang {
    PAGE.try_with(|p| p.0).unwrap_or(Lang::Bn)
}

pub fn en() -> bool {
    current() == Lang::En
}

pub fn back() -> String {
    PAGE.try_with(|p| p.1.clone()).unwrap_or_else(|_| "/".into())
}

pub fn t(bn: &'static str, en: &'static str) -> &'static str {
    if self::en() { en } else { bn }
}

/// `format!` with a Bangla and an English pattern. Both take the same values in the same order.
#[macro_export]
macro_rules! tf {
    ($bn:literal, $en:literal $(, $value:expr)* $(,)?) => {
        if $crate::lang::en() { format!($en $(, $value)*) } else { format!($bn $(, $value)*) }
    };
}

/// Only a path on this server, never another site.
pub fn safe_back(path: &str) -> &str {
    let ok = path.starts_with('/')
        && !path.starts_with("//")
        && path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    if ok { path } else { "/" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn language_belongs_to_one_request() {
        assert_eq!(t("ক", "a"), "ক");
        let n = 3;
        scope(Lang::En, "/x".into(), async {
            assert_eq!((t("ক", "a"), tf!("{n}টি {}", "{n} {}", 1), back()), ("a", "3 1".to_string(), "/x".to_string()));
        })
        .await;
        assert_eq!(tf!("{n}টি", "{n} pcs"), "3টি");
    }

    #[test]
    fn back_stays_on_this_server() {
        for ok in ["/", "/pc/3", "/?status=critical&q=a%20b"] {
            assert_eq!(safe_back(ok), ok);
        }
        for bad in ["", "https://x", "//x", "/\\x", "/a\r\nb", "javascript:1"] {
            assert_eq!(safe_back(bad), "/", "{bad}");
        }
    }
}
