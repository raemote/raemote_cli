//! Server-token and signature authentication.

use axum::http::HeaderMap;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use subtle::ConstantTimeEq;

use crate::db::{Account, Database, Server, now_unix};
use crate::error::ApiError;
use crate::protocol::{b64_decode, decode_lower_hex, hex_encode, request_canonical};

const TIMESTAMP_SKEW_SECS: u64 = 60;
const NONCE_WINDOW_SECS: u64 = 300;

#[derive(Debug, FromRow)]
struct ServerAccountRow {
    server_id: String,
    account_id: String,
    node: String,
    token_hash: String,
    revoked: i64,
    id: String,
    verifier_hash: String,
    plan: String,
    status: String,
    valid_until: Option<i64>,
    suspended: i64,
}

impl ServerAccountRow {
    fn into_parts(self) -> (Server, Account) {
        (
            Server {
                server_id: self.server_id,
                account_id: self.account_id,
                node: self.node,
                token_hash: self.token_hash,
                revoked: self.revoked,
            },
            Account {
                id: self.id,
                verifier_hash: self.verifier_hash,
                plan: self.plan,
                status: self.status,
                valid_until: self.valid_until,
                suspended: self.suspended,
            },
        )
    }
}

/// Authenticate a signed server request.
///
/// The caller must pass the exact body bytes; hashing or re-serializing before
/// this point would break the signature.
pub async fn authenticate_signed(
    db: &Database,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(Server, Account), ApiError> {
    let token = bearer(headers)?;
    let node = header(headers, "x-raemote-node")?;
    let timestamp = header(headers, "x-raemote-timestamp")?
        .parse::<u64>()
        .map_err(|_| ApiError::unauthenticated("invalid timestamp"))?;
    let nonce = header(headers, "x-raemote-nonce")?;
    let signature = header(headers, "x-raemote-signature")?;
    if b64_decode(&nonce).map(|value| value.len()).ok() != Some(16) {
        return Err(ApiError::unauthenticated("invalid nonce"));
    }
    let signature = b64_decode(&signature)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .ok_or_else(|| ApiError::unauthenticated("invalid signature encoding"))?;
    let now = now_unix();
    if timestamp.abs_diff(now) > TIMESTAMP_SKEW_SECS {
        return Err(ApiError::unauthenticated(
            "timestamp outside the allowed window",
        ));
    }

    let token_hash = hash_token(&token);
    let row: Option<ServerAccountRow> = sqlx::query_as(
        "SELECT s.server_id, s.account_id, s.node, s.token_hash, s.revoked,
                a.id, a.verifier_hash, a.plan, a.status, a.valid_until, a.suspended
         FROM servers s JOIN accounts a ON a.id = s.account_id
         WHERE s.token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(db.pool())
    .await?;
    let Some(row) = row else {
        return Err(ApiError::unauthenticated("unknown server token"));
    };
    if row
        .token_hash
        .as_bytes()
        .ct_eq(token_hash.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(ApiError::unauthenticated("unknown server token"));
    }
    if row.revoked != 0 {
        return Err(ApiError::forbidden(
            "server_revoked",
            "this server credential has been revoked",
        ));
    }
    if row.node != node {
        return Err(ApiError::forbidden(
            "server_not_enrolled",
            "this node is not enrolled under the server token",
        ));
    }

    let public = decode_lower_hex(&node)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .ok_or_else(|| ApiError::unauthenticated("invalid node public key"))?;
    let canonical = request_canonical(&node, method, path, timestamp, &nonce, body);
    let signature = Signature::from_bytes(&signature);
    public
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|_| {
            ApiError::new(
                axum::http::StatusCode::UNAUTHORIZED,
                "bad_signature",
                "request signature verification failed",
            )
        })?;

    sqlx::query("DELETE FROM nonces WHERE expires_at < ?")
        .bind(now as i64)
        .execute(db.pool())
        .await?;
    let inserted = sqlx::query(
        "INSERT INTO nonces (server_id, nonce, expires_at) VALUES (?, ?, ?)
         ON CONFLICT(server_id, nonce) DO NOTHING",
    )
    .bind(&row.server_id)
    .bind(&nonce)
    .bind((now + NONCE_WINDOW_SECS) as i64)
    .execute(db.pool())
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::conflict(
            "replayed_nonce",
            "this nonce has already been used",
        ));
    }

    let (server, account) = row.into_parts();
    if account.suspended != 0 || account.status == "suspended" {
        return Err(ApiError::forbidden(
            "account_suspended",
            "this account is suspended",
        ));
    }
    Ok((server, account))
}

/// Authenticate an account-level request (server enrollment).
#[allow(dead_code)]
pub async fn authenticate_account(
    db: &Database,
    account_id: &str,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    authenticate_account_inner(db, account_id, headers, false).await
}

/// Authenticate an account-level request even when the account is suspended.
///
/// Account deletion must remain available to a suspended user; every grant or
/// credential route uses [`authenticate_account`] instead.
pub async fn authenticate_account_allow_suspended(
    db: &Database,
    account_id: &str,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    authenticate_account_inner(db, account_id, headers, true).await
}

async fn authenticate_account_inner(
    db: &Database,
    account_id: &str,
    headers: &HeaderMap,
    allow_suspended: bool,
) -> Result<Account, ApiError> {
    let verifier = bearer(headers)?;
    let verifier_hash = hash_verifier(&verifier)?;
    let account: Option<Account> = sqlx::query_as(
        "SELECT id, verifier_hash, plan, status, valid_until, suspended
         FROM accounts WHERE id = ?",
    )
    .bind(account_id)
    .fetch_optional(db.pool())
    .await?;
    let Some(account) = account else {
        return Err(ApiError::unauthenticated("unknown account"));
    };
    if account
        .verifier_hash
        .as_bytes()
        .ct_eq(verifier_hash.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(ApiError::unauthenticated("invalid account verifier"));
    }
    if !allow_suspended && account.suspended != 0 {
        return Err(ApiError::forbidden(
            "account_suspended",
            "this account is suspended",
        ));
    }
    Ok(account)
}

/// Authenticate the operator-only admin routes.
#[allow(dead_code)]
pub fn authenticate_admin(headers: &HeaderMap, expected: Option<&str>) -> Result<(), ApiError> {
    let Some(expected) = expected else {
        return Err(ApiError::not_found(
            "admin_not_configured",
            "admin routes are disabled",
        ));
    };
    let token = bearer(headers)?;
    if token.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
        return Err(ApiError::unauthenticated("invalid admin credential"));
    }
    Ok(())
}

/// SHA-256 of a server token, lowercase hex.
pub fn hash_token(token: &str) -> String {
    hex_encode(&Sha256::digest(token.as_bytes()))
}

/// SHA-256 of the decoded 32-byte account verifier.
pub fn hash_verifier(verifier: &str) -> Result<String, ApiError> {
    let bytes = b64_decode(verifier).map_err(|_| ApiError::invalid("invalid account verifier"))?;
    if bytes.len() != 32 {
        return Err(ApiError::invalid("account verifier must be 32 bytes"));
    }
    Ok(hex_encode(&Sha256::digest(&bytes)))
}

fn bearer(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthenticated("missing Authorization header"))?;
    let value = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .ok_or_else(|| ApiError::unauthenticated("Authorization must be Bearer"))?;
    if value.is_empty() || value.len() > 512 {
        return Err(ApiError::unauthenticated("invalid bearer token"));
    }
    Ok(value.to_string())
}

fn header(headers: &HeaderMap, name: &str) -> Result<String, ApiError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| ApiError::unauthenticated(format!("missing {name}")))
}
