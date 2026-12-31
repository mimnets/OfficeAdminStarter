//! Items the owner marked as known. An approval belongs to a check and a fingerprint, so it stops
//! working by itself when the file, its signer or the command changes.

use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct Approvals(HashMap<(String, String), String>);

impl Approvals {
    pub fn new(rows: impl IntoIterator<Item = (String, String, String)>) -> Self {
        Self(rows.into_iter().map(|(check, key, reason)| ((check, key), reason)).collect())
    }

    pub fn reason(&self, check_id: &str, key: &str) -> Option<&str> {
        self.0.get(&(check_id.to_string(), key.to_string())).map(String::as_str)
    }
}
