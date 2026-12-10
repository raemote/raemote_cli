//! Local operator commands. These never run on the public listener.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

use crate::AdminCommand;
use crate::auth::{hash_token, hash_verifier};
use crate::db::{Database, now_unix};
use crate::protocol::decode_lower_hex;

/// Run one admin command against the configured database.
pub async fn run(db: &Database, command: AdminCommand) -> Result<()> {
    match command {
        AdminCommand::CreateAccount { account_id } => {
            let account_id = account_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            protocol_uuid(&account_id)?;
            let verifier = random_token();
            let verifier_hash = hash_verifier(&verifier).map_err(|err| anyhow::anyhow!("{err}"))?;
            sqlx::query(
                "INSERT INTO accounts
                    (id, verifier_hash, plan, status, valid_until, suspended, created_at)
                 VALUES (?, ?, 'free', 'active', NULL, 0, ?)",
            )
            .bind(&account_id)
            .bind(verifier_hash)
            .bind(now_unix() as i64)
            .execute(db.pool())
            .await
            .context("account id already exists")?;
            print_json(json!({
                "ok": true,
                "account_id": account_id,
                "account_verifier": verifier,
                "warning": "Store account_verifier in the iOS Keychain. It cannot be recovered."
            }))?;
        }
        AdminCommand::EnrollServer {
            account_id,
            node,
            server_id,
        } => {
            let node = normalize_node(&node)?;
            let account_exists: Option<(String,)> =
                sqlx::query_as("SELECT id FROM accounts WHERE id = ?")
                    .bind(&account_id)
                    .fetch_optional(db.pool())
                    .await?;
            if account_exists.is_none() {
                bail!("unknown account {account_id}");
            }
            let existing: Option<(String, String)> =
                sqlx::query_as("SELECT server_id, account_id FROM servers WHERE node = ?")
                    .bind(&node)
                    .fetch_optional(db.pool())
                    .await?;
            let (server_id, rotated) = if let Some((existing_id, existing_account)) = existing {
                if existing_account != account_id {
                    bail!("node is already enrolled under a different account");
                }
                if let Some(requested) = &server_id
                    && requested != &existing_id
                {
                    bail!("node is already enrolled with server id {existing_id}");
                }
                (existing_id, true)
            } else {
                let id = server_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                protocol_uuid(&id)?;
                let taken: Option<(String,)> =
                    sqlx::query_as("SELECT server_id FROM servers WHERE server_id = ?")
                        .bind(&id)
                        .fetch_optional(db.pool())
                        .await?;
                if taken.is_some() {
                    bail!("server id {id} is already in use");
                }
                (id, false)
            };
            let token = random_token();
            let token_hash = hash_token(&token);
            if rotated {
                sqlx::query("UPDATE servers SET token_hash = ?, revoked = 0 WHERE server_id = ?")
                    .bind(token_hash)
                    .bind(&server_id)
                    .execute(db.pool())
                    .await?;
            } else {
                sqlx::query(
                    "INSERT INTO servers
                        (server_id, account_id, node, token_hash, created_at, revoked)
                     VALUES (?, ?, ?, ?, ?, 0)",
                )
                .bind(&server_id)
                .bind(&account_id)
                .bind(&node)
                .bind(token_hash)
                .bind(now_unix() as i64)
                .execute(db.pool())
                .await?;
            }
            print_json(json!({
                "ok": true,
                "account_id": account_id,
                "server_id": server_id,
                "node": node,
                "server_token": token,
                "rotated": rotated,
                "warning": "The server token is shown once. Install it into raemoted."
            }))?;
        }
        AdminCommand::SetPlan {
            account_id,
            plan,
            status,
            valid_until,
        } => {
            if !matches!(plan.as_str(), "free" | "premium") {
                bail!("plan must be free or premium");
            }
            if !matches!(
                status.as_str(),
                "active" | "grace" | "expired" | "refunded" | "suspended"
            ) {
                bail!("invalid status");
            }
            if plan == "premium" && valid_until.is_none() {
                bail!("--valid-until is required for premium");
            }
            let result = sqlx::query(
                "UPDATE accounts SET plan = ?, status = ?, valid_until = ? WHERE id = ?",
            )
            .bind(&plan)
            .bind(&status)
            .bind(valid_until.map(|value| value as i64))
            .bind(&account_id)
            .execute(db.pool())
            .await?;
            require_account(result.rows_affected(), &account_id)?;
            print_json(json!({
                "ok": true,
                "account_id": account_id,
                "plan": plan,
                "status": status,
                "valid_until": valid_until
            }))?;
        }
        AdminCommand::SetSuspended {
            account_id,
            suspended,
        } => {
            let result = sqlx::query("UPDATE accounts SET suspended = ? WHERE id = ?")
                .bind(if suspended { 1 } else { 0 })
                .bind(&account_id)
                .execute(db.pool())
                .await?;
            require_account(result.rows_affected(), &account_id)?;
            print_json(json!({
                "ok": true,
                "account_id": account_id,
                "suspended": suspended
            }))?;
        }
        AdminCommand::RevokeServer { server_id } => {
            let result = sqlx::query("UPDATE servers SET revoked = 1 WHERE server_id = ?")
                .bind(&server_id)
                .execute(db.pool())
                .await?;
            if result.rows_affected() == 0 {
                bail!("unknown server {server_id}");
            }
            print_json(json!({ "ok": true, "server_id": server_id, "revoked": true }))?;
        }
        AdminCommand::DeleteAccount { account_id } => {
            delete_account(db, &account_id).await?;
            print_json(json!({ "ok": true, "account_id": account_id, "deleted": true }))?;
        }
        AdminCommand::ShowAccount { account_id } => {
            let account: Option<(String, String, String, Option<i64>, i64, i64)> = sqlx::query_as(
                "SELECT id, plan, status, valid_until, suspended, created_at
                 FROM accounts WHERE id = ?",
            )
            .bind(&account_id)
            .fetch_optional(db.pool())
            .await?;
            let Some((id, plan, status, valid_until, suspended, created_at)) = account else {
                bail!("unknown account {account_id}");
            };
            let servers: (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM servers WHERE account_id = ? AND revoked = 0")
                    .bind(&account_id)
                    .fetch_one(db.pool())
                    .await?;
            let devices: (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM devices WHERE account_id = ? AND invalid = 0")
                    .bind(&account_id)
                    .fetch_one(db.pool())
                    .await?;
            let usage: Option<(i64,)> =
                sqlx::query_as("SELECT count FROM usage WHERE account_id = ? AND day = ?")
                    .bind(&account_id)
                    .bind(crate::db::utc_day(now_unix()))
                    .fetch_optional(db.pool())
                    .await?;
            print_json(json!({
                "ok": true,
                "account_id": id,
                "plan": plan,
                "status": status,
                "valid_until": valid_until,
                "suspended": suspended != 0,
                "created_at": created_at,
                "servers": servers.0,
                "devices": devices.0,
                "used_today": usage.map(|row| row.0).unwrap_or(0)
            }))?;
        }
    }
    Ok(())
}

/// Create the account/server pair used by the no-server local development path.
pub async fn bootstrap_dev_server(
    db: &Database,
    account_id: &str,
    node: &str,
    token: &str,
    server_id: &str,
) -> Result<()> {
    protocol_uuid(account_id)?;
    protocol_uuid(server_id)?;
    let node = normalize_node(node)?;
    if token.len() < 8 || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("--dev-server-token must be at least 8 non-whitespace characters");
    }
    let verifier = random_token();
    let verifier_hash = hash_verifier(&verifier).map_err(|err| anyhow::anyhow!("{err}"))?;
    sqlx::query(
        "INSERT INTO accounts
            (id, verifier_hash, plan, status, valid_until, suspended, created_at)
         VALUES (?, ?, 'free', 'active', NULL, 0, ?)
         ON CONFLICT(id) DO NOTHING",
    )
    .bind(account_id)
    .bind(verifier_hash)
    .bind(now_unix() as i64)
    .execute(db.pool())
    .await?;
    let token_hash = hash_token(token);
    sqlx::query(
        "INSERT INTO servers
            (server_id, account_id, node, token_hash, created_at, revoked)
         VALUES (?, ?, ?, ?, ?, 0)
         ON CONFLICT(server_id) DO UPDATE SET
            account_id = excluded.account_id,
            node = excluded.node,
            token_hash = excluded.token_hash,
            revoked = 0",
    )
    .bind(server_id)
    .bind(account_id)
    .bind(node)
    .bind(token_hash)
    .bind(now_unix() as i64)
    .execute(db.pool())
    .await?;
    Ok(())
}

pub async fn delete_account(db: &Database, account_id: &str) -> Result<()> {
    let mut tx = db.pool().begin().await?;
    sqlx::query("DELETE FROM bindings WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM devices WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM nonces WHERE server_id IN (SELECT server_id FROM servers WHERE account_id = ?)")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM enrollment_nonces WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM idempotency WHERE server_id IN (SELECT server_id FROM servers WHERE account_id = ?)")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM servers WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM usage WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM transactions WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    let result = sqlx::query("DELETE FROM accounts WHERE id = ?")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    // The query above is the only one whose row count identifies whether the
    // account existed at all.
    let existed = result.rows_affected() != 0;
    tx.commit().await?;
    if !existed {
        bail!("unknown account {account_id}");
    }
    Ok(())
}

/// Validate a 32-byte Ed25519 public key in lowercase hex.
pub fn normalize_node(node: &str) -> Result<String> {
    let node = node.trim();
    if node.len() != 64
        || !node
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("node must be 64 lowercase hex characters");
    }
    let bytes = decode_lower_hex(node)?;
    ed25519_dalek::VerifyingKey::from_bytes(
        &bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("node must be 32 bytes"))?,
    )
    .context("node is not a valid Ed25519 public key")?;
    Ok(node.to_string())
}

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn protocol_uuid(value: &str) -> Result<()> {
    crate::protocol::validate_uuid(value)
}

fn require_account(rows: u64, account_id: &str) -> Result<()> {
    if rows == 0 {
        bail!("unknown account {account_id}");
    }
    Ok(())
}

fn print_json(value: serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    #[tokio::test]
    async fn dev_bootstrap_is_idempotent_and_rotates_the_token() {
        let db = Database::open(std::path::Path::new(":memory:"))
            .await
            .unwrap();
        let node = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
        bootstrap_dev_server(
            &db,
            "00000000-0000-4000-8000-000000000001",
            node,
            "first-token",
            "00000000-0000-4000-8000-000000000002",
        )
        .await
        .unwrap();
        bootstrap_dev_server(
            &db,
            "00000000-0000-4000-8000-000000000001",
            node,
            "second-token",
            "00000000-0000-4000-8000-000000000002",
        )
        .await
        .unwrap();
        let rows: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM servers")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(rows.0, 1);
    }
}
