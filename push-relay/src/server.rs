//! HTTP router and handlers for the push relay + entitlement service.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::apns::{ApnsFailure, ApnsSender, ApnsTarget, Environment};
use crate::auth::authenticate_signed;
use crate::crypto::MasterKey;
use crate::db::{Account, Database, Device, EffectivePlan, next_midnight, now_unix, utc_day};
use crate::entitlement::AppleNotificationVerifier;
use crate::error::ApiError;
use crate::protocol::{
    MAX_APNS_PAYLOAD_BYTES, MAX_BODY_BYTES, PushBody, apns_payload, namespaced_collapse,
    normalize_apns_token, sha256_hex, validate_push_body, validate_topic, validate_uuid,
};

const APPLE_BODY_BYTES: usize = 256 * 1024;
const IDEMPOTENCY_SECS: u64 = 24 * 60 * 60;

/// Shared relay state.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub apns: Arc<dyn ApnsSender>,
    pub master: MasterKey,
    pub topics: Arc<Vec<String>>,
    pub apns_environment: Environment,
    pub apple: Arc<dyn AppleNotificationVerifier>,
    rate: Arc<DeviceRateLimiter>,
}

impl AppState {
    /// Build state with the v1 per-device rate limit (1/s, burst 5).
    pub fn new(
        db: Database,
        apns: Arc<dyn ApnsSender>,
        master: MasterKey,
        topics: Vec<String>,
        apns_environment: Environment,
        apple: Arc<dyn AppleNotificationVerifier>,
    ) -> Self {
        Self {
            db,
            apns,
            master,
            topics: Arc::new(topics),
            apns_environment,
            apple,
            rate: Arc::new(DeviceRateLimiter::new(1.0, 5.0)),
        }
    }
}

/// Build the public router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/servers", post(server_enrollment_disabled))
        .route("/v1/devices", post(register_device))
        .route(
            "/v1/devices/{device_id}",
            axum::routing::delete(delete_device),
        )
        .route("/v1/push", post(push))
        .route("/v1/usage", get(usage))
        .route(
            "/v1/servers/{server_id}/entitlement",
            post(server_entitlement),
        )
        .route("/v1/apple/notifications", post(apple_notification))
        .layer(DefaultBodyLimit::max(APPLE_BODY_BYTES))
        .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    sqlx::query("SELECT 1")
        .execute(state.db.pool())
        .await
        .map_err(|err| {
            tracing::error!("health check database failure: {err}");
            ApiError::unavailable("database_unavailable", "database is not ready")
        })?;
    Ok(Json(json!({
        "ok": true,
        "service": "raemote-push-relay",
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

async fn server_enrollment_disabled() -> ApiError {
    ApiError::not_found(
        "server_enrollment_admin_only",
        "public server enrollment is disabled in v1",
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBody {
    apns_token: String,
    environment: String,
    topic: String,
    previous_device_id: Option<String>,
}

async fn register_device(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require_json(&headers)?;
    require_body_size(&body, MAX_BODY_BYTES)?;
    let (server, account) =
        authenticate_signed(&state.db, &headers, "POST", uri.path(), &body).await?;
    let request: RegisterBody = parse_json(&body)?;
    let apns_token = normalize_apns_token(&request.apns_token)?;
    let environment = parse_environment(&request.environment)?;
    if environment != state.apns_environment {
        return Err(ApiError::invalid(format!(
            "this relay accepts {} APNs tokens only",
            state.apns_environment.as_str()
        )));
    }
    validate_topic(&request.topic)?;
    if !state.topics.iter().any(|topic| topic == &request.topic) {
        return Err(ApiError::invalid("APNs topic is not allowed by this relay"));
    }
    if let Some(previous) = &request.previous_device_id {
        validate_uuid(previous)?;
    }
    let effective = account.effective(now_unix());
    let fingerprint = state.master.fingerprint(&apns_token);
    let ciphertext = state.master.encrypt_token(&apns_token).map_err(|err| {
        tracing::error!("encrypt APNs token: {err:#}");
        ApiError::internal("could not store the device registration")
    })?;
    let now = now_unix();
    let mut tx = state.db.pool().begin().await?;

    let existing: Option<Device> = sqlx::query_as(
        "SELECT device_id, account_id, token_ciphertext, token_fingerprint,
                environment, topic, invalid
         FROM devices WHERE account_id = ? AND token_fingerprint = ?",
    )
    .bind(&account.id)
    .bind(&fingerprint)
    .fetch_optional(&mut *tx)
    .await?;

    let device_id = if let Some(existing) = &existing {
        sqlx::query(
            "UPDATE devices
             SET token_ciphertext = ?, environment = ?, topic = ?, invalid = 0
             WHERE device_id = ?",
        )
        .bind(&ciphertext)
        .bind(environment.as_str())
        .bind(&request.topic)
        .bind(&existing.device_id)
        .execute(&mut *tx)
        .await?;
        existing.device_id.clone()
    } else {
        let count: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM devices WHERE account_id = ? AND invalid = 0")
                .bind(&account.id)
                .fetch_one(&mut *tx)
                .await?;
        if count.0 as u64 >= effective.limits.devices {
            return Err(ApiError::forbidden(
                "device_limit",
                format!(
                    "the {} plan allows {} registered device(s)",
                    effective.plan, effective.limits.devices
                ),
            ));
        }
        let device_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO devices
                (device_id, account_id, token_ciphertext, token_fingerprint,
                 environment, topic, created_at, invalid)
             VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        )
        .bind(&device_id)
        .bind(&account.id)
        .bind(&ciphertext)
        .bind(&fingerprint)
        .bind(environment.as_str())
        .bind(&request.topic)
        .bind(now as i64)
        .execute(&mut *tx)
        .await?;
        device_id
    };

    if let Some(previous) = &request.previous_device_id
        && previous != &device_id
    {
        let deleted = sqlx::query(
            "DELETE FROM bindings WHERE server_id = ? AND device_id = ? AND account_id = ?",
        )
        .bind(&server.server_id)
        .bind(previous)
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
        if deleted.rows_affected() != 0 {
            delete_device_if_unbound(&mut tx, previous).await?;
        }
    }

    sqlx::query(
        "INSERT INTO bindings (server_id, device_id, account_id, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(server_id, device_id) DO UPDATE SET account_id = excluded.account_id",
    )
    .bind(&server.server_id)
    .bind(&device_id)
    .bind(&account.id)
    .bind(now as i64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let used = usage_today(&state.db, &account.id).await?;
    let remaining = effective.limits.push_per_day.saturating_sub(used);
    Ok(Json(json!({
        "ok": true,
        "device_id": device_id,
        "remaining": remaining,
    })))
}

async fn delete_device(
    State(state): State<AppState>,
    Path(device_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    validate_uuid(&device_id)?;
    let (server, account) =
        authenticate_signed(&state.db, &headers, "DELETE", uri.path(), &body).await?;
    let mut tx = state.db.pool().begin().await?;
    let binding: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM bindings
         WHERE server_id = ? AND device_id = ? AND account_id = ?",
    )
    .bind(&server.server_id)
    .bind(&device_id)
    .bind(&account.id)
    .fetch_optional(&mut *tx)
    .await?;
    if binding.is_some() {
        sqlx::query("DELETE FROM bindings WHERE server_id = ? AND device_id = ?")
            .bind(&server.server_id)
            .bind(&device_id)
            .execute(&mut *tx)
            .await?;
        delete_device_if_unbound(&mut tx, &device_id).await?;
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    tx.rollback().await?;

    let known: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM devices WHERE device_id = ? AND account_id = ?")
            .bind(&device_id)
            .bind(&account.id)
            .fetch_optional(state.db.pool())
            .await?;
    if known.is_some() {
        Err(ApiError::not_found(
            "device_not_found",
            "this server is not bound to the device",
        ))
    } else {
        // Idempotent delete for an absent device.
        Ok(StatusCode::NO_CONTENT)
    }
}

async fn push(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require_json(&headers)?;
    require_body_size(&body, MAX_BODY_BYTES)?;
    let (server, account) =
        authenticate_signed(&state.db, &headers, "POST", uri.path(), &body).await?;
    let push_body: PushBody = parse_json(&body)?;
    let now = now_unix();
    validate_push_body(&push_body, now)?;
    let body_hash = sha256_hex(&body);

    let device: Option<Device> = sqlx::query_as(
        "SELECT d.device_id, d.account_id, d.token_ciphertext, d.token_fingerprint,
                d.environment, d.topic, d.invalid
         FROM devices d
         JOIN bindings b
           ON b.device_id = d.device_id AND b.account_id = d.account_id
         WHERE b.server_id = ? AND b.account_id = ? AND d.device_id = ?",
    )
    .bind(&server.server_id)
    .bind(&account.id)
    .bind(&push_body.device_id)
    .fetch_optional(state.db.pool())
    .await?;
    let Some(device) = device else {
        return Err(ApiError::forbidden(
            "forbidden_binding",
            "this server is not bound to the device",
        ));
    };
    if device.invalid != 0 {
        return Err(ApiError::new(
            StatusCode::GONE,
            "device_gone",
            "the APNs token is no longer valid; register the device again",
        ));
    }

    // Reserve the idempotency key before quota or APNs work. A concurrent
    // duplicate with the same body waits as `in_progress`; a different body is
    // a hard conflict.
    let inserted = sqlx::query(
        "INSERT INTO idempotency (server_id, id, body_hash, response, created_at)
         VALUES (?, ?, ?, NULL, ?)
         ON CONFLICT(server_id, id) DO NOTHING",
    )
    .bind(&server.server_id)
    .bind(&push_body.id)
    .bind(&body_hash)
    .bind(now as i64)
    .execute(state.db.pool())
    .await?;
    if inserted.rows_affected() == 0 {
        let existing: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT body_hash, response FROM idempotency WHERE server_id = ? AND id = ?",
        )
        .bind(&server.server_id)
        .bind(&push_body.id)
        .fetch_optional(state.db.pool())
        .await?;
        let Some((existing_hash, response)) = existing else {
            return Err(ApiError::conflict(
                "id_conflict",
                "the idempotency record disappeared; retry with a fresh message id",
            ));
        };
        if existing_hash != body_hash {
            return Err(ApiError::conflict(
                "id_conflict",
                "this message id was already used with different content",
            ));
        }
        if let Some(response) = response {
            let value = serde_json::from_str(&response).unwrap_or_else(|_| {
                json!({
                    "ok": true,
                    "id": push_body.id,
                    "replayed": true,
                })
            });
            return Ok(Json(value));
        }
        return Err(ApiError::conflict(
            "id_in_progress",
            "this message id is already being sent",
        ));
    }

    if !state
        .rate
        .allow(&format!("{}:{}", account.id, push_body.device_id))
    {
        delete_idempotency(&state.db, &server.server_id, &push_body.id).await?;
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "per-device notification rate limit reached",
        )
        .with_retry_after(1));
    }

    let effective = account.effective(now);
    let day = utc_day(now);
    let limit = effective.limits.push_per_day;
    let quota = sqlx::query(
        "INSERT INTO usage (account_id, day, count) VALUES (?, ?, 1)
         ON CONFLICT(account_id, day)
         DO UPDATE SET count = count + 1 WHERE count < ?",
    )
    .bind(&account.id)
    .bind(&day)
    .bind(limit as i64)
    .execute(state.db.pool())
    .await?;
    if quota.rows_affected() == 0 {
        delete_idempotency(&state.db, &server.server_id, &push_body.id).await?;
        return Err(ApiError::quota(next_midnight(now).saturating_sub(now)));
    }
    let used = usage_today(&state.db, &account.id).await?;
    let remaining = limit.saturating_sub(used);
    let _ = sqlx::query("DELETE FROM idempotency WHERE created_at < ?")
        .bind(now.saturating_sub(IDEMPOTENCY_SECS) as i64)
        .execute(state.db.pool())
        .await;

    let token = match state.master.decrypt_token(&device.token_ciphertext) {
        Ok(token) => token,
        Err(err) => {
            tracing::error!(device_id = %device.device_id, "stored APNs token is unreadable: {err:#}");
            release_quota(&state.db, &account.id, &day).await?;
            delete_idempotency(&state.db, &server.server_id, &push_body.id).await?;
            return Err(ApiError::internal(
                "stored device token is unreadable; the device must re-register",
            ));
        }
    };
    let target = ApnsTarget {
        token,
        topic: device.topic.clone(),
        environment: parse_environment(&device.environment)?,
    };
    let payload = apns_payload(&server.node, &push_body);
    if payload.len() > MAX_APNS_PAYLOAD_BYTES {
        release_quota(&state.db, &account.id, &day).await?;
        delete_idempotency(&state.db, &server.server_id, &push_body.id).await?;
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "final APNs payload exceeds 4096 bytes",
        ));
    }
    let collapse = push_body
        .collapse
        .as_deref()
        .map(|value| namespaced_collapse(&server.node, value));
    let apns_id = uuid::Uuid::new_v4().to_string();
    let receipt = match state
        .apns
        .send(
            &target,
            &payload,
            push_body.exp,
            collapse.as_deref(),
            &apns_id,
        )
        .await
    {
        Ok(receipt) => receipt,
        Err(failure) => {
            release_quota(&state.db, &account.id, &day).await?;
            delete_idempotency(&state.db, &server.server_id, &push_body.id).await?;
            return Err(handle_apns_failure(&state.db, &device, &account, failure).await);
        }
    };

    let response = json!({
        "ok": true,
        "id": push_body.id,
        "apns_id": receipt.apns_id,
        "remaining": remaining,
    });
    if let Err(err) =
        sqlx::query("UPDATE idempotency SET response = ? WHERE server_id = ? AND id = ?")
            .bind(serde_json::to_string(&response).unwrap_or_default())
            .bind(&server.server_id)
            .bind(&push_body.id)
            .execute(state.db.pool())
            .await
    {
        // APNs already accepted the notification. Returning an error would
        // invite a retry and a duplicate, so keep the accepted result visible
        // and log the persistence failure.
        tracing::error!(
            message_id = %push_body.id,
            "APNs accepted the push but the idempotency response was not stored: {err}"
        );
    }
    Ok(Json(response))
}

async fn usage(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let (_server, account) =
        authenticate_signed(&state.db, &headers, "GET", uri.path(), &body).await?;
    let now = now_unix();
    let effective = account.effective(now);
    let used = usage_today(&state.db, &account.id).await?;
    Ok(Json(usage_json(&effective, used, now)))
}

async fn server_entitlement(
    State(state): State<AppState>,
    Path(server_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    validate_uuid(&server_id)?;
    let (server, account) =
        authenticate_signed(&state.db, &headers, "POST", uri.path(), &body).await?;
    if server.server_id != server_id {
        return Err(ApiError::not_found(
            "server_not_found",
            "this credential is not scoped to that server",
        ));
    }
    let effective = account.effective(now_unix());
    Ok(Json(json!({
        "account_id": account.id,
        "plan": effective.plan,
        "status": effective.status,
        "valid_until": effective.valid_until,
        "limits": effective.limits,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleNotificationBody {
    #[serde(rename = "signedPayload")]
    signed_payload: String,
}

async fn apple_notification(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require_json(&headers)?;
    require_body_size(&body, APPLE_BODY_BYTES)?;
    let request: AppleNotificationBody = parse_json(&body)?;
    let verified = state.apple.verify(&request.signed_payload).await?;
    let inserted = sqlx::query(
        "INSERT INTO apple_notifications (notification_uuid, received_at, payload)
         VALUES (?, ?, ?)
         ON CONFLICT(notification_uuid) DO NOTHING",
    )
    .bind(&verified.notification_uuid)
    .bind(now_unix() as i64)
    .bind(&request.signed_payload)
    .execute(state.db.pool())
    .await?;
    if inserted.rows_affected() == 0 {
        return Ok(Json(json!({ "ok": true, "duplicate": true })));
    }
    let ignored = apply_apple_event(&state.db, &verified).await?;
    Ok(Json(json!({ "ok": true, "ignored": ignored })))
}

async fn apply_apple_event(
    db: &Database,
    event: &crate::entitlement::VerifiedTransaction,
) -> Result<bool, ApiError> {
    let owned_by: Option<(String,)> = sqlx::query_as(
        "SELECT account_id FROM transactions WHERE original_transaction_id = ?",
    )
    .bind(&event.original_transaction_id)
    .fetch_optional(db.pool())
    .await?;
    if let Some((existing_account,)) = owned_by
        && existing_account != event.account_id
    {
        // A subscription belongs to one Raemote account. Never let a later
        // notification silently move it; the user needs support-assisted
        // recovery, and the existing account keeps its entitlement.
        tracing::warn!(
            original_transaction_id = %event.original_transaction_id,
            existing_account = %existing_account,
            event_account = %event.account_id,
            notification = %event.notification_type,
            "App Store subscription is already linked to a different account; ignoring event"
        );
        return Ok(true);
    }
    let account: Option<Account> = sqlx::query_as(
        "SELECT id, verifier_hash, plan, status, valid_until, suspended
         FROM accounts WHERE id = ?",
    )
    .bind(&event.account_id)
    .fetch_optional(db.pool())
    .await?;
    if account.is_none() {
        tracing::warn!(
            account_id = %event.account_id,
            notification = %event.notification_type,
            "verified App Store event references an unknown account"
        );
        return Ok(true);
    }
    let now = now_unix();
    let expires = event
        .expires_date_ms
        .and_then(|value| u64::try_from(value / 1000).ok());
    let revoked = event.revocation_date_ms.is_some();
    let event_name = event.notification_type.as_str();
    let subtype = event.subtype.as_deref();

    let (plan, status, valid_until) = match event_name {
        "SUBSCRIBED" | "DID_RENEW" if !revoked => ("premium", "active", expires),
        "DID_FAIL_TO_RENEW" if subtype == Some("GRACE_PERIOD") && !revoked => {
            ("premium", "grace", expires)
        }
        "DID_FAIL_TO_RENEW" | "GRACE_PERIOD_EXPIRED" | "EXPIRED" => ("free", "expired", expires),
        "REFUND" | "REVOKE" => ("free", "refunded", None),
        "REFUND_REVERSED" if expires.is_some_and(|end| end > now) => ("premium", "active", expires),
        "REFUND_REVERSED" => ("free", "expired", expires),
        // Renewal-status changes do not alter access until expiry. UNKNOWN and
        // future event types are acknowledged but not allowed to grant access.
        _ => return Ok(true),
    };

    let mut tx = db.pool().begin().await?;
    sqlx::query(
        "INSERT INTO transactions
            (original_transaction_id, account_id, product_id, environment,
             expires_at, revoked_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(original_transaction_id) DO UPDATE SET
            account_id = excluded.account_id,
            product_id = excluded.product_id,
            environment = excluded.environment,
            expires_at = excluded.expires_at,
            revoked_at = excluded.revoked_at,
            updated_at = excluded.updated_at",
    )
    .bind(&event.original_transaction_id)
    .bind(&event.account_id)
    .bind(&event.product_id)
    .bind(&event.environment)
    .bind(expires.map(|value| value as i64))
    .bind(if revoked { Some(now as i64) } else { None })
    .bind(now as i64)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE accounts SET plan = ?, status = ?, valid_until = ? WHERE id = ?")
        .bind(plan)
        .bind(status)
        .bind(valid_until.map(|value| value as i64))
        .bind(&event.account_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(
        account_id = %event.account_id,
        notification = %event_name,
        transaction_id = %event.transaction_id,
        plan,
        status,
        "applied App Store entitlement event"
    );
    Ok(false)
}

async fn handle_apns_failure(
    db: &Database,
    device: &Device,
    account: &Account,
    failure: ApnsFailure,
) -> ApiError {
    match failure {
        ApnsFailure::InvalidToken { reason } => {
            tracing::warn!(
                device_id = %device.device_id,
                reason = %reason,
                "APNs token is invalid; deleting bindings"
            );
            if let Err(err) = invalidate_device(db, device, account).await {
                tracing::error!(device_id = %device.device_id, "device cleanup failed: {err:#}");
            }
            ApiError::new(
                StatusCode::GONE,
                "device_gone",
                "the APNs token is no longer valid; register the device again",
            )
        }
        ApnsFailure::PayloadTooLarge => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "APNs rejected the payload as too large",
        ),
        ApnsFailure::Rejected { status, reason } => {
            tracing::warn!(apns_status = status, reason = %reason, "APNs rejected push");
            if status == 429 {
                ApiError::unavailable("apns_unavailable", "APNs rate limited the relay")
                    .with_retry_after(5)
            } else {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "apns_rejected",
                    "APNs rejected the notification",
                )
            }
        }
        ApnsFailure::Unavailable {
            status,
            reason,
            retry_after,
        } => {
            tracing::warn!(
                apns_status = status,
                reason = %reason,
                "APNs temporarily unavailable"
            );
            let mut error =
                ApiError::unavailable("apns_unavailable", "APNs is temporarily unavailable");
            if let Some(retry_after) = retry_after {
                error = error.with_retry_after(retry_after);
            }
            error
        }
    }
}

async fn invalidate_device(
    db: &Database,
    device: &Device,
    account: &Account,
) -> Result<(), sqlx::Error> {
    let mut tx = db.pool().begin().await?;
    sqlx::query("DELETE FROM bindings WHERE device_id = ? AND account_id = ?")
        .bind(&device.device_id)
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM devices WHERE device_id = ? AND account_id = ?")
        .bind(&device.device_id)
        .bind(&account.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

async fn delete_device_if_unbound(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    device_id: &str,
) -> Result<(), sqlx::Error> {
    let bindings: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM bindings WHERE device_id = ?")
        .bind(device_id)
        .fetch_one(&mut **tx)
        .await?;
    if bindings.0 == 0 {
        sqlx::query("DELETE FROM devices WHERE device_id = ?")
            .bind(device_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn usage_today(db: &Database, account_id: &str) -> Result<u64, ApiError> {
    let day = utc_day(now_unix());
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT count FROM usage WHERE account_id = ? AND day = ?")
            .bind(account_id)
            .bind(day)
            .fetch_optional(db.pool())
            .await?;
    Ok(row.map(|value| value.0.max(0) as u64).unwrap_or(0))
}

async fn release_quota(db: &Database, account_id: &str, day: &str) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE usage SET count = count - 1
         WHERE account_id = ? AND day = ? AND count > 0",
    )
    .bind(account_id)
    .bind(day)
    .execute(db.pool())
    .await?;
    Ok(())
}

async fn delete_idempotency(
    db: &Database,
    server_id: &str,
    message_id: &str,
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM idempotency WHERE server_id = ? AND id = ?")
        .bind(server_id)
        .bind(message_id)
        .execute(db.pool())
        .await?;
    Ok(())
}

fn usage_json(effective: &EffectivePlan, used: u64, now: u64) -> Value {
    let limit = effective.limits.push_per_day;
    json!({
        "day": utc_day(now),
        "used": used,
        "limit": limit,
        "remaining": limit.saturating_sub(used),
        "reset_at": next_midnight(now),
        "plan": effective.plan,
        "status": effective.status,
    })
}

fn parse_environment(value: &str) -> Result<Environment, ApiError> {
    match value {
        "development" => Ok(Environment::Development),
        "production" => Ok(Environment::Production),
        _ => Err(ApiError::invalid(
            "environment must be development or production",
        )),
    }
}

fn require_json(headers: &HeaderMap) -> Result<(), ApiError> {
    let value = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::invalid("Content-Type must be application/json"))?;
    if value
        .split(';')
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    {
        Ok(())
    } else {
        Err(ApiError::invalid("Content-Type must be application/json"))
    }
}

fn require_body_size(body: &[u8], limit: usize) -> Result<(), ApiError> {
    if body.len() > limit {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "request body is too large",
        ));
    }
    Ok(())
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|err| ApiError::invalid(format!("invalid JSON: {err}")))
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

struct DeviceRateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
    rate_per_sec: f64,
    burst: f64,
}

impl DeviceRateLimiter {
    fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            rate_per_sec,
            burst,
        }
    }

    fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().expect("rate limiter poisoned");
        if buckets.len() > 100_000 {
            buckets.retain(|_, bucket| now.duration_since(bucket.updated).as_secs() < 600);
        }
        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: self.burst,
            updated: now,
        });
        let elapsed = now.duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The health route's tuple response is intentionally simple; this helper
/// gives tests a stable way to exercise error conversion.
#[allow(dead_code)]
fn _status_error(status: StatusCode, code: &str) -> impl IntoResponse {
    ApiError::new(status, code, "error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apns::MockApns;
    use crate::db::Database;
    use crate::entitlement::UnconfiguredAppleVerifier;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer as _, SigningKey};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const SEED: [u8; 32] = [7; 32];
    fn edge_node() -> String {
        let key = SigningKey::from_bytes(&SEED);
        hex(&key.verifying_key().to_bytes())
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    async fn test_state(path: &std::path::Path) -> (AppState, String, String) {
        let db = Database::open(std::path::Path::new(":memory:"))
            .await
            .unwrap();
        let account_id = "11111111-1111-4111-8111-111111111111";
        let server_id = "22222222-2222-4222-8222-222222222222";
        let server_token = "test-server-token";
        sqlx::query(
            "INSERT INTO accounts (id, verifier_hash, plan, status, valid_until, suspended, created_at)
             VALUES (?, '', 'free', 'active', NULL, 0, ?)",
        )
        .bind(account_id)
        .bind(now_unix() as i64)
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO servers (server_id, account_id, node, token_hash, created_at, revoked)
             VALUES (?, ?, ?, ?, ?, 0)",
        )
        .bind(server_id)
        .bind(account_id)
        .bind(edge_node())
        .bind(crate::auth::hash_token(server_token))
        .bind(now_unix() as i64)
        .execute(db.pool())
        .await
        .unwrap();
        let apns = Arc::new(MockApns::new(path.to_path_buf(), 200, None));
        let state = AppState::new(
            db,
            apns,
            MasterKey::from_hex(&"11".repeat(32)).unwrap(),
            vec!["top.raemote.connector".into()],
            Environment::Development,
            Arc::new(UnconfiguredAppleVerifier),
        );
        (state, server_id.to_string(), server_token.to_string())
    }

    fn signed_request(
        method: &str,
        path: &str,
        body: &[u8],
        token: &str,
        nonce_byte: u8,
    ) -> Request<Body> {
        let timestamp = now_unix();
        let nonce = URL_SAFE_NO_PAD.encode([nonce_byte; 16]);
        let canonical =
            crate::protocol::request_canonical(&edge_node(), method, path, timestamp, &nonce, body);
        let signature = SigningKey::from_bytes(&SEED).sign(canonical.as_bytes());
        Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("x-raemote-node", edge_node())
            .header("x-raemote-timestamp", timestamp.to_string())
            .header("x-raemote-nonce", nonce)
            .header(
                "x-raemote-signature",
                URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            )
            .header("content-type", "application/json")
            .body(Body::from(body.to_vec()))
            .unwrap()
    }

    async fn json_body(response: axum::response::Response) -> Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    #[tokio::test]
    async fn health_and_signed_device_flow() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("apns.jsonl");
        let (state, _server_id, token) = test_state(&sink).await;
        let app = router(state);
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(json_body(health).await["ok"], true);

        let register = serde_json::json!({
            "apns_token": "aabbcc",
            "environment": "development",
            "topic": "top.raemote.connector"
        });
        let body = serde_json::to_vec(&register).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/devices", &body, &token, 1))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let registered = json_body(response).await;
        let device_id = registered["device_id"].as_str().unwrap().to_string();
        assert_eq!(registered["remaining"], 20);

        let push = serde_json::json!({
            "v": 1,
            "id": "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e",
            "device_id": device_id,
            "key_id": "a1b2c3d4e5f60708",
            "nonce": "EBESExQVFhcYGRob",
            "ct": "75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q",
            "exp": now_unix() + 600,
            "collapse": "build",
            "priority": "normal"
        });
        let push_body = serde_json::to_vec(&push).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/push", &push_body, &token, 2))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let pushed = json_body(response).await;
        assert_eq!(pushed["ok"], true);
        assert_eq!(pushed["remaining"], 19);
        let sink_text = std::fs::read_to_string(&sink).unwrap();
        assert!(sink_text.contains("\"status\":200"));
        assert!(sink_text.contains("\"collapse\":\"ea4a6c63-build\""));

        let response = app
            .clone()
            .oneshot(signed_request("GET", "/v1/usage", &[], &token, 3))
            .await
            .unwrap();
        let usage = json_body(response).await;
        assert_eq!(usage["used"], 1);
        assert_eq!(usage["remaining"], 19);

        let delete_path = format!("/v1/devices/{device_id}");
        let response = app
            .clone()
            .oneshot(signed_request("DELETE", &delete_path, &[], &token, 4))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn duplicate_id_replays_without_spending_quota() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("apns.jsonl");
        let (state, _server_id, token) = test_state(&sink).await;
        let app = router(state);
        let register = serde_json::json!({
            "apns_token": "aabbcc",
            "environment": "development",
            "topic": "top.raemote.connector"
        });
        let body = serde_json::to_vec(&register).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/devices", &body, &token, 10))
            .await
            .unwrap();
        let device_id = json_body(response).await["device_id"]
            .as_str()
            .unwrap()
            .to_string();
        let push = serde_json::json!({
            "v": 1,
            "id": "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e",
            "device_id": device_id,
            "key_id": "a1b2c3d4e5f60708",
            "nonce": "EBESExQVFhcYGRob",
            "ct": "75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q",
            "exp": now_unix() + 600,
            "collapse": null,
            "priority": "normal"
        });
        let body = serde_json::to_vec(&push).unwrap();
        for nonce in [20, 21] {
            let response = app
                .clone()
                .oneshot(signed_request("POST", "/v1/push", &body, &token, nonce))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let lines = std::fs::read_to_string(&sink).unwrap();
        assert_eq!(lines.lines().count(), 1);
        let usage = app
            .clone()
            .oneshot(signed_request("GET", "/v1/usage", &[], &token, 22))
            .await
            .unwrap();
        assert_eq!(json_body(usage).await["used"], 1);
    }

    #[tokio::test]
    async fn entitlement_refresh_reflects_plan_and_suspension() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("apns.jsonl");
        let (state, server_id, token) = test_state(&sink).await;
        let db = state.db.clone();
        let app = router(state);
        let path = format!("/v1/servers/{server_id}/entitlement");
        let response = app
            .clone()
            .oneshot(signed_request("POST", &path, &[], &token, 40))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let snapshot = json_body(response).await;
        assert_eq!(snapshot["plan"], "free");
        assert_eq!(snapshot["limits"]["push_per_day"], 20);

        let valid_until = now_unix() + 3600;
        sqlx::query(
            "UPDATE accounts SET plan = 'premium', status = 'active', valid_until = ? WHERE id = ?",
        )
        .bind(valid_until as i64)
        .bind("11111111-1111-4111-8111-111111111111")
        .execute(db.pool())
        .await
        .unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", &path, &[], &token, 41))
            .await
            .unwrap();
        let snapshot = json_body(response).await;
        assert_eq!(snapshot["plan"], "premium");
        assert_eq!(snapshot["limits"]["push_per_day"], 1000);
        assert_eq!(snapshot["valid_until"], valid_until);

        sqlx::query("UPDATE accounts SET suspended = 1 WHERE id = ?")
            .bind("11111111-1111-4111-8111-111111111111")
            .execute(db.pool())
            .await
            .unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", &path, &[], &token, 42))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(response).await["error"], "account_suspended");
    }

    #[tokio::test]
    async fn a_subscription_cannot_move_between_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("apns.jsonl");
        let (state, _server_id, _token) = test_state(&sink).await;
        let db = state.db.clone();
        let owner = "11111111-1111-4111-8111-111111111111";
        let stranger = "33333333-3333-4333-8333-333333333333";
        sqlx::query(
            "INSERT INTO accounts (id, verifier_hash, plan, status, valid_until, suspended, created_at)
             VALUES (?, '', 'free', 'active', NULL, 0, ?)",
        )
        .bind(stranger)
        .bind(now_unix() as i64)
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO transactions
                (original_transaction_id, account_id, product_id, environment,
                 expires_at, revoked_at, updated_at)
             VALUES ('1000000000000000', ?, 'com.raemote.premium.monthly',
                     'Sandbox', ?, NULL, ?)",
        )
        .bind(owner)
        .bind((now_unix() + 3600) as i64)
        .bind(now_unix() as i64)
        .execute(db.pool())
        .await
        .unwrap();

        let event = crate::entitlement::VerifiedTransaction {
            notification_uuid: "44444444-4444-4444-8444-444444444444".into(),
            notification_type: "DID_RENEW".into(),
            subtype: None,
            environment: "Sandbox".into(),
            original_transaction_id: "1000000000000000".into(),
            transaction_id: "1000000000000001".into(),
            account_id: stranger.into(),
            product_id: "com.raemote.premium.monthly".into(),
            expires_date_ms: Some((now_unix() + 7200) as i64 * 1000),
            revocation_date_ms: None,
        };
        assert!(apply_apple_event(&db, &event).await.unwrap());

        let transaction_owner: (String,) = sqlx::query_as(
            "SELECT account_id FROM transactions WHERE original_transaction_id = ?",
        )
        .bind("1000000000000000")
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(transaction_owner.0, owner);
        let stranger_plan: (String, String) =
            sqlx::query_as("SELECT plan, status FROM accounts WHERE id = ?")
                .bind(stranger)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(stranger_plan, ("free".into(), "active".into()));
    }

    #[tokio::test]
    async fn exhausted_quota_returns_429_and_does_not_call_apns() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("apns.jsonl");
        let (state, _server_id, token) = test_state(&sink).await;
        let db = state.db.clone();
        let app = router(state);
        let register = serde_json::json!({
            "apns_token": "aabbcc",
            "environment": "development",
            "topic": "top.raemote.connector"
        });
        let body = serde_json::to_vec(&register).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/devices", &body, &token, 50))
            .await
            .unwrap();
        let device_id = json_body(response).await["device_id"]
            .as_str()
            .unwrap()
            .to_string();
        sqlx::query("INSERT INTO usage (account_id, day, count) VALUES (?, ?, 20)")
            .bind("11111111-1111-4111-8111-111111111111")
            .bind(utc_day(now_unix()))
            .execute(db.pool())
            .await
            .unwrap();
        let push = serde_json::json!({
            "v": 1,
            "id": "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e",
            "device_id": device_id,
            "key_id": "a1b2c3d4e5f60708",
            "nonce": "EBESExQVFhcYGRob",
            "ct": "75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q",
            "exp": now_unix() + 600,
            "collapse": null,
            "priority": "normal"
        });
        let body = serde_json::to_vec(&push).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/push", &body, &token, 51))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(json_body(response).await["error"], "quota_exceeded");
        assert!(!sink.exists());
    }

    #[tokio::test]
    async fn invalid_apns_token_deletes_the_binding() {
        let dir = tempfile::tempdir().unwrap();
        let sink = dir.path().join("apns.jsonl");
        let db = Database::open(std::path::Path::new(":memory:"))
            .await
            .unwrap();
        let account_id = "11111111-1111-4111-8111-111111111111";
        let server_id = "22222222-2222-4222-8222-222222222222";
        let token = "test-server-token";
        sqlx::query(
            "INSERT INTO accounts (id, verifier_hash, plan, status, valid_until, suspended, created_at)
             VALUES (?, '', 'free', 'active', NULL, 0, ?)",
        )
        .bind(account_id)
        .bind(now_unix() as i64)
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO servers (server_id, account_id, node, token_hash, created_at, revoked)
             VALUES (?, ?, ?, ?, ?, 0)",
        )
        .bind(server_id)
        .bind(account_id)
        .bind(edge_node())
        .bind(crate::auth::hash_token(token))
        .bind(now_unix() as i64)
        .execute(db.pool())
        .await
        .unwrap();
        let database = db.clone();
        let state = AppState::new(
            db,
            Arc::new(MockApns::new(sink.clone(), 410, None)),
            MasterKey::from_hex(&"22".repeat(32)).unwrap(),
            vec!["top.raemote.connector".into()],
            Environment::Development,
            Arc::new(UnconfiguredAppleVerifier),
        );
        let app = router(state);
        let register = serde_json::json!({
            "apns_token": "aabbcc",
            "environment": "development",
            "topic": "top.raemote.connector"
        });
        let body = serde_json::to_vec(&register).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/devices", &body, token, 30))
            .await
            .unwrap();
        let device_id = json_body(response).await["device_id"]
            .as_str()
            .unwrap()
            .to_string();
        let push = serde_json::json!({
            "v": 1,
            "id": "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e",
            "device_id": device_id,
            "key_id": "a1b2c3d4e5f60708",
            "nonce": "EBESExQVFhcYGRob",
            "ct": "75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q",
            "exp": now_unix() + 600,
            "collapse": null,
            "priority": "normal"
        });
        let body = serde_json::to_vec(&push).unwrap();
        let response = app
            .clone()
            .oneshot(signed_request("POST", "/v1/push", &body, token, 31))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GONE);
        let error = json_body(response).await;
        assert_eq!(error["error"], "device_gone");
        let bindings: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM bindings")
            .fetch_one(database.pool())
            .await
            .unwrap();
        assert_eq!(bindings.0, 0);
    }

    #[test]
    fn rate_limiter_has_a_burst_and_refills() {
        let limiter = DeviceRateLimiter::new(1.0, 2.0);
        assert!(limiter.allow("a"));
        assert!(limiter.allow("a"));
        assert!(!limiter.allow("a"));
        assert!(limiter.allow("b"));
    }
}
