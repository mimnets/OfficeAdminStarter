use std::path::Path;

use sqlx::{
    FromRow, Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow, SqliteSynchronous},
};

use crate::{approvals::Approvals, crypto::sha256_hex, fmt::now, report::Report};

type Result<T> = std::result::Result<T, sqlx::Error>;

pub struct Store {
    pool: SqlitePool,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub id: i64,
    pub device_uuid: String,
    pub hostname: String,
    pub label: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub id: i64,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct StoredReport {
    pub received_at: i64,
    pub json: String,
}

pub struct ApprovalRow {
    pub id: i64,
    pub check_id: String,
    pub item_text: String,
    /// Empty for approvals made before there was an English page.
    pub item_text_en: String,
    pub reason: String,
    pub created_at: i64,
    /// None means every PC.
    pub hostname: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    New,
    /// The same PC sent this report before. It is not stored twice.
    Duplicate,
    /// Another PC already used this report id.
    Conflict,
    TooMany,
}

const DEVICE: &str = "SELECT id, device_uuid, hostname, label, status, created_at FROM devices";
const MAX_REPORTS_PER_DAY: i64 = 100;
const MAX_PENDING: i64 = 100;

/// Database changes in order. Never edit an old one: add a new file and a new line.
const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_init.sql"), include_str!("../migrations/0002_approvals.sql"), include_str!("../migrations/0003_approval_text_en.sql")];

async fn migrate(pool: &SqlitePool) -> Result<()> {
    let done: i64 = sqlx::query_scalar("PRAGMA user_version").fetch_one(pool).await?;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(done.max(0) as usize) {
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(*sql).execute(&mut *tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("PRAGMA user_version = {}", i + 1))).execute(&mut *tx).await?;
        tx.commit().await?;
    }
    Ok(())
}

impl<'r> FromRow<'r, SqliteRow> for Device {
    fn from_row(r: &'r SqliteRow) -> Result<Self> {
        Ok(Self {
            id: r.try_get("id")?,
            device_uuid: r.try_get("device_uuid")?,
            hostname: r.try_get("hostname")?,
            label: r.try_get("label")?,
            status: r.try_get("status")?,
            created_at: r.try_get("created_at")?,
        })
    }
}

impl<'r> FromRow<'r, SqliteRow> for Token {
    fn from_row(r: &'r SqliteRow) -> Result<Self> {
        Ok(Self { id: r.try_get("id")?, created_at: r.try_get("created_at")?, expires_at: r.try_get("expires_at")? })
    }
}

impl<'r> FromRow<'r, SqliteRow> for StoredReport {
    fn from_row(r: &'r SqliteRow) -> Result<Self> {
        Ok(Self { received_at: r.try_get("received_at")?, json: r.try_get("json")? })
    }
}

impl Store {
    pub async fn open(path: &Path) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_secs(10));
        let pool = SqlitePoolOptions::new().max_connections(4).connect_with(options).await?;
        migrate(&pool).await?;
        Ok(Self { pool })
    }

    // ---- password and sessions ----

    pub async fn password_hash(&self) -> Result<Option<String>> {
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'password'").fetch_optional(&self.pool).await
    }

    /// Returns false if a password was already set, so a setup code cannot replace it.
    pub async fn set_first_password(&self, hash: &str) -> Result<bool> {
        let r = sqlx::query("INSERT INTO settings (key, value) VALUES ('password', ?) ON CONFLICT DO NOTHING")
            .bind(hash)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn clear_password(&self) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM settings WHERE key = 'password'").execute(&mut *tx).await?;
        sqlx::query("DELETE FROM sessions").execute(&mut *tx).await?;
        tx.commit().await
    }

    pub async fn add_session(&self, token: &str, csrf: &str) -> Result<()> {
        let t = now();
        sqlx::query("INSERT INTO sessions (token_hash, csrf, created_at, last_seen) VALUES (?, ?, ?, ?)")
            .bind(sha256_hex(token))
            .bind(csrf)
            .bind(t)
            .bind(t)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Finds a live session, notes that it was used, and returns its CSRF token.
    pub async fn use_session(&self, token: &str, idle_seconds: i64, max_seconds: i64) -> Result<Option<String>> {
        let t = now();
        sqlx::query_scalar(
            "UPDATE sessions SET last_seen = ? WHERE token_hash = ? AND last_seen > ? AND created_at > ? RETURNING csrf",
        )
        .bind(t)
        .bind(sha256_hex(token))
        .bind(t - idle_seconds)
        .bind(t - max_seconds)
        .fetch_optional(&self.pool)
        .await
    }

    pub async fn end_session(&self, token: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?").bind(sha256_hex(token)).execute(&self.pool).await?;
        Ok(())
    }

    // ---- enrolment ----

    pub async fn add_token(&self, token: &str, valid_seconds: i64) -> Result<()> {
        sqlx::query("INSERT INTO enrol_tokens (token_hash, created_at, expires_at) VALUES (?, ?, ?)")
            .bind(sha256_hex(token))
            .bind(now())
            .bind(now() + valid_seconds)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn live_tokens(&self) -> Result<Vec<Token>> {
        sqlx::query_as(
            "SELECT id, created_at, expires_at FROM enrol_tokens WHERE cancelled = 0 AND expires_at > ? ORDER BY id DESC",
        )
        .bind(now())
        .fetch_all(&self.pool)
        .await
    }

    pub async fn cancel_token(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE enrol_tokens SET cancelled = 1 WHERE id = ?").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    /// Adds a PC if the token is good. Returns the new status, or None if it was refused.
    /// A name or id that is already known waits for the owner, so nobody can replace a PC quietly.
    pub async fn enrol(&self, token: &str, uuid: &str, hostname: &str, key: &str) -> Result<Option<String>> {
        // One statement, so two PCs with the same name cannot both become active.
        sqlx::query_scalar(
            "INSERT INTO devices (device_uuid, hostname, key_hash, status, created_at)
             SELECT ?1, ?2, ?3,
                    CASE WHEN EXISTS (SELECT 1 FROM devices
                                      WHERE device_uuid = ?1 OR lower(hostname) = lower(?2))
                         THEN 'pending' ELSE 'active' END,
                    ?4
             WHERE EXISTS (SELECT 1 FROM enrol_tokens
                           WHERE token_hash = ?5 AND cancelled = 0 AND expires_at > ?4)
               AND (SELECT count(*) FROM devices WHERE status = 'pending') < ?6
             RETURNING status",
        )
        .bind(uuid)
        .bind(hostname)
        .bind(sha256_hex(key))
        .bind(now())
        .bind(sha256_hex(token))
        .bind(MAX_PENDING)
        .fetch_optional(&self.pool)
        .await
    }

    // ---- devices ----

    pub async fn device_by_key(&self, key: &str) -> Result<Option<Device>> {
        sqlx::query_as("SELECT id, device_uuid, hostname, label, status, created_at FROM devices WHERE key_hash = ?")
            .bind(sha256_hex(key))
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn devices(&self) -> Result<Vec<Device>> {
        sqlx::query_as(DEVICE).fetch_all(&self.pool).await
    }

    pub async fn device(&self, id: i64) -> Result<Option<Device>> {
        sqlx::query_as("SELECT id, device_uuid, hostname, label, status, created_at FROM devices WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
    }

    pub async fn set_label(&self, id: i64, label: &str) -> Result<()> {
        sqlx::query("UPDATE devices SET label = ? WHERE id = ?").bind(label).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn revoke(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE devices SET status = 'revoked' WHERE id = ?").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    /// Approves a waiting PC. With `replace`, older entries with the same name or id are the same
    /// machine: their reports and label move to the new entry.
    pub async fn approve(&self, id: i64, replace: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let changed = sqlx::query("UPDATE devices SET status = 'active' WHERE id = ? AND status = 'pending'")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if changed == 1 && replace {
            const OLD: &str = "SELECT o.id FROM devices o JOIN devices n ON n.id = ?1
                 WHERE o.id <> n.id AND o.status <> 'pending'
                   AND (o.device_uuid = n.device_uuid OR lower(o.hostname) = lower(n.hostname))";
            let old: Vec<i64> = sqlx::query_scalar(OLD).bind(id).fetch_all(&mut *tx).await?;
            for o in old {
                sqlx::query("UPDATE reports SET device_id = ? WHERE device_id = ?")
                    .bind(id)
                    .bind(o)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("UPDATE OR IGNORE approvals SET device_id = ? WHERE device_id = ?")
                    .bind(id)
                    .bind(o)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("UPDATE devices SET label = (SELECT label FROM devices WHERE id = ?1) WHERE id = ?2 AND label = ''")
                    .bind(o)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("DELETE FROM devices WHERE id = ?").bind(o).execute(&mut *tx).await?;
            }
        }
        tx.commit().await
    }

    pub async fn reject(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM devices WHERE id = ? AND status = 'pending'").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    // ---- approvals ----

    /// What counts for one PC: its own approvals and those for every PC.
    pub async fn approvals_for(&self, device: i64) -> Result<Approvals> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT check_id, fingerprint, reason FROM approvals WHERE device_id IS NULL OR device_id = ?",
        )
        .bind(device)
        .fetch_all(&self.pool)
        .await?;
        Ok(Approvals::new(rows))
    }

    pub async fn add_approval(&self, check_id: &str, key: &str, device: Option<i64>, [bn, en]: [&str; 2], reason: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO approvals (check_id, fingerprint, device_id, item_text, item_text_en, reason, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(check_id)
        .bind(key)
        .bind(device)
        .bind(bn)
        .bind(en)
        .bind(reason)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn approvals(&self) -> Result<Vec<ApprovalRow>> {
        let rows = sqlx::query(
            "SELECT a.id, a.check_id, a.item_text, a.item_text_en, a.reason, a.created_at, d.hostname
             FROM approvals a LEFT JOIN devices d ON d.id = a.device_id ORDER BY a.id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(ApprovalRow {
                    id: r.try_get("id")?,
                    check_id: r.try_get("check_id")?,
                    item_text: r.try_get("item_text")?,
                    item_text_en: r.try_get("item_text_en")?,
                    reason: r.try_get("reason")?,
                    created_at: r.try_get("created_at")?,
                    hostname: r.try_get("hostname")?,
                })
            })
            .collect()
    }

    pub async fn undo_approval(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM approvals WHERE id = ?").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    // ---- reports ----

    pub async fn save_report(&self, device: i64, r: &Report) -> Result<Saved> {
        let owner = "SELECT device_id FROM reports WHERE report_id = ?";
        let id = r.report_id.to_lowercase();
        if let Some(d) = sqlx::query_scalar::<_, i64>(owner).bind(&id).fetch_optional(&self.pool).await? {
            return Ok(if d == device { Saved::Duplicate } else { Saved::Conflict });
        }
        let today: i64 = sqlx::query_scalar("SELECT count(*) FROM reports WHERE device_id = ? AND received_at > ?")
            .bind(device)
            .bind(now() - 86400)
            .fetch_one(&self.pool)
            .await?;
        if today >= MAX_REPORTS_PER_DAY {
            return Ok(Saved::TooMany);
        }
        let json = serde_json::to_string(r).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
        let done = sqlx::query(
            "INSERT INTO reports (report_id, device_id, received_at, kind, json) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT DO NOTHING",
        )
        .bind(&id)
        .bind(device)
        .bind(now())
        .bind(&r.kind)
        .bind(json)
        .execute(&self.pool)
        .await?;
        Ok(if done.rows_affected() == 1 { Saved::New } else { Saved::Duplicate })
    }

    pub async fn latest_report(&self, device: i64) -> Result<Option<StoredReport>> {
        sqlx::query_as("SELECT received_at, json FROM reports WHERE device_id = ? ORDER BY received_at DESC, id DESC LIMIT 1")
            .bind(device)
            .fetch_optional(&self.pool)
            .await
    }

    /// Deletes what is no longer needed. The newest report of each PC always stays.
    pub async fn clean_up(&self, keep_days: i64) -> Result<()> {
        let t = now();
        sqlx::query(
            "DELETE FROM reports WHERE received_at < ?
             AND id NOT IN (SELECT max(id) FROM reports GROUP BY device_id)",
        )
        .bind(t - keep_days * 86400)
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM sessions WHERE created_at < ?").bind(t - 86400).execute(&self.pool).await?;
        sqlx::query("DELETE FROM enrol_tokens WHERE expires_at < ?").bind(t - 86400).execute(&self.pool).await?;
        Ok(())
    }
}
