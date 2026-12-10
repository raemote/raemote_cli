//! SQLite schema and shared row types.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::FromRow;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

/// Account row.
#[allow(dead_code)]
#[derive(Debug, Clone, FromRow)]
pub struct Account {
    /// Anonymous account id.
    pub id: String,
    /// SHA-256 verifier of the account master key.
    pub verifier_hash: String,
    /// `free` or `premium`.
    pub plan: String,
    /// `active`, `grace`, `expired`, `refunded`, or `suspended`.
    pub status: String,
    /// Paid-period end.
    pub valid_until: Option<i64>,
    /// Abuse suspension flag.
    pub suspended: i64,
}

/// Server enrollment row.
#[allow(dead_code)]
#[derive(Debug, Clone, FromRow)]
pub struct Server {
    /// Entitlement-service server id.
    pub server_id: String,
    /// Owning account.
    pub account_id: String,
    /// Server iroh node id (Ed25519 public key hex).
    pub node: String,
    /// SHA-256 of the server token.
    pub token_hash: String,
    /// Revoked flag.
    pub revoked: i64,
}

/// Registered APNs device.
#[allow(dead_code)]
#[derive(Debug, Clone, FromRow)]
pub struct Device {
    /// Opaque relay device id.
    pub device_id: String,
    /// Owning account.
    pub account_id: String,
    /// Encrypted APNs token.
    pub token_ciphertext: Vec<u8>,
    /// HMAC fingerprint for deduplication.
    pub token_fingerprint: String,
    /// `development` or `production`.
    pub environment: String,
    /// APNs topic.
    pub topic: String,
    /// Invalid-token flag.
    pub invalid: i64,
}

/// Plan limits, serialized verbatim to clients.
#[derive(Debug, Clone, Serialize)]
pub struct PlanLimits {
    /// Notifications per UTC day.
    pub push_per_day: u64,
    /// Registered devices.
    pub devices: u64,
    /// Registered servers.
    pub servers: u64,
}

/// Effective entitlement after applying expiry/suspension rules.
#[derive(Debug, Clone)]
pub struct EffectivePlan {
    /// Effective plan (`free` or `premium`).
    pub plan: String,
    /// Effective status.
    pub status: String,
    /// Paid-period end, when known.
    pub valid_until: Option<u64>,
    /// Effective limits.
    pub limits: PlanLimits,
}

impl Account {
    /// Apply expiry, refund, and suspension rules.
    pub fn effective(&self, now: u64) -> EffectivePlan {
        if self.suspended != 0 {
            return EffectivePlan {
                plan: "free".into(),
                status: "suspended".into(),
                valid_until: None,
                limits: plan_limits("free"),
            };
        }
        let valid_until = self.valid_until.map(|v| v.max(0) as u64);
        let premium_active = self.plan == "premium"
            && matches!(self.status.as_str(), "active" | "grace")
            && valid_until.is_some_and(|end| end > now);
        if premium_active {
            EffectivePlan {
                plan: "premium".into(),
                status: self.status.clone(),
                valid_until,
                limits: plan_limits("premium"),
            }
        } else {
            let status = if self.plan == "premium" && self.status == "active" {
                "expired".to_string()
            } else {
                self.status.clone()
            };
            EffectivePlan {
                plan: "free".into(),
                status,
                valid_until,
                limits: plan_limits("free"),
            }
        }
    }
}

/// Limits for a plan.
pub fn plan_limits(plan: &str) -> PlanLimits {
    match plan {
        "premium" => PlanLimits {
            push_per_day: 1000,
            devices: 10,
            servers: 10,
        },
        _ => PlanLimits {
            push_per_day: 20,
            devices: 2,
            servers: 1,
        },
    }
}

/// SQLite handle.
#[derive(Clone)]
pub struct Database {
    pool: sqlx::SqlitePool,
}

impl Database {
    /// Open (creating if needed) and migrate a SQLite database.
    pub async fn open(path: &Path) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let max_connections = if path == Path::new(":memory:") { 1 } else { 5 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .connect_with(options)
            .await
            .with_context(|| format!("open SQLite database {}", path.display()))?;
        let db = Self { pool };
        db.migrate().await?;
        Ok(db)
    }

    /// The underlying pool (handlers use small runtime queries).
    pub fn pool(&self) -> &sqlx::SqlitePool {
        &self.pool
    }

    async fn migrate(&self) -> Result<()> {
        let statements = [
            "CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                verifier_hash TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                status TEXT NOT NULL DEFAULT 'active',
                valid_until INTEGER,
                suspended INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS servers (
                server_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                node TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                UNIQUE(account_id, node)
            )",
            "CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                token_ciphertext BLOB NOT NULL,
                token_fingerprint TEXT NOT NULL,
                environment TEXT NOT NULL,
                topic TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                invalid INTEGER NOT NULL DEFAULT 0,
                UNIQUE(account_id, token_fingerprint)
            )",
            "CREATE TABLE IF NOT EXISTS bindings (
                server_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(server_id, device_id)
            )",
            "CREATE TABLE IF NOT EXISTS usage (
                account_id TEXT NOT NULL,
                day TEXT NOT NULL,
                count INTEGER NOT NULL,
                PRIMARY KEY(account_id, day)
            )",
            "CREATE TABLE IF NOT EXISTS nonces (
                server_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY(server_id, nonce)
            )",
            "CREATE TABLE IF NOT EXISTS enrollment_nonces (
                account_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY(account_id, nonce)
            )",
            "CREATE TABLE IF NOT EXISTS idempotency (
                server_id TEXT NOT NULL,
                id TEXT NOT NULL,
                body_hash TEXT NOT NULL,
                response TEXT,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(server_id, id)
            )",
            "CREATE TABLE IF NOT EXISTS apple_notifications (
                notification_uuid TEXT PRIMARY KEY,
                received_at INTEGER NOT NULL,
                payload TEXT NOT NULL
            )",
            "CREATE TABLE IF NOT EXISTS transactions (
                original_transaction_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                product_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                expires_at INTEGER,
                revoked_at INTEGER,
                updated_at INTEGER NOT NULL
            )",
        ];
        for statement in statements {
            sqlx::query(statement).execute(&self.pool).await?;
        }
        Ok(())
    }
}

/// Current Unix seconds.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// UTC day (`YYYY-MM-DD`) for quota accounting.
pub fn utc_day(now: u64) -> String {
    chrono::DateTime::from_timestamp(now as i64, 0)
        .unwrap_or_else(|| chrono::DateTime::from_timestamp(0, 0).unwrap())
        .format("%Y-%m-%d")
        .to_string()
}

/// Next UTC midnight.
pub fn next_midnight(now: u64) -> u64 {
    let datetime = chrono::DateTime::from_timestamp(now as i64, 0)
        .unwrap_or_else(|| chrono::DateTime::from_timestamp(0, 0).unwrap());
    let next = (datetime.date_naive() + chrono::Days::new(1))
        .and_hms_opt(0, 0, 0)
        .expect("midnight is valid");
    next.and_utc().timestamp().max(0) as u64
}
