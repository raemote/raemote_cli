//! Apple entitlement verification boundary.
//!
//! The push relay never verifies Apple receipts. This module is the narrow
//! adapter the entitlement service will implement with Apple's JWS chain
//! validation. Shipping the unconfigured adapter deliberately fails closed:
//! a deployment cannot accidentally grant premium from an unverified payload.

use async_trait::async_trait;
use serde::Deserialize;

use crate::error::ApiError;

/// One verified App Store transaction or notification.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifiedTransaction {
    /// App Store notification UUID, used for idempotency.
    pub notification_uuid: String,
    /// Notification type (`SUBSCRIBED`, `DID_RENEW`, `REFUND`, ...).
    pub notification_type: String,
    /// Subtype (`GRACE_PERIOD`, `INITIAL_BUY`, ...), when supplied.
    pub subtype: Option<String>,
    /// Environment (`Sandbox` or `Production`).
    pub environment: String,
    /// Stable subscription identity.
    pub original_transaction_id: String,
    /// Transaction id for this event.
    pub transaction_id: String,
    /// Raemote account id from `appAccountToken`.
    pub account_id: String,
    /// Product id.
    pub product_id: String,
    /// Paid-period end, in milliseconds since the Unix epoch.
    pub expires_date_ms: Option<i64>,
    /// Revocation time, in milliseconds since the Unix epoch.
    pub revocation_date_ms: Option<i64>,
}

/// Verification boundary for App Store Server Notifications V2.
#[async_trait]
pub trait AppleNotificationVerifier: Send + Sync {
    /// Verify the JWS chain and signature, then extract the transaction.
    ///
    /// Implementations MUST reject an unsigned/unknown root, a mismatched
    /// bundle id, an unknown product, and sandbox transactions in production.
    async fn verify(&self, signed_payload: &str) -> Result<VerifiedTransaction, ApiError>;
}

/// Fail-closed placeholder used until the entitlement deployment supplies a
/// vetted JWS/certificate-chain verifier.
pub struct UnconfiguredAppleVerifier;

#[async_trait]
impl AppleNotificationVerifier for UnconfiguredAppleVerifier {
    async fn verify(&self, _signed_payload: &str) -> Result<VerifiedTransaction, ApiError> {
        Err(ApiError::unavailable(
            "apple_verification_unconfigured",
            "App Store notification verification is not configured on this relay",
        ))
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub struct MockAppleVerifier {
    /// Fixed verified value (or a fixed error).
    pub result: Result<VerifiedTransaction, String>,
}

#[cfg(test)]
#[async_trait]
impl AppleNotificationVerifier for MockAppleVerifier {
    async fn verify(&self, _signed_payload: &str) -> Result<VerifiedTransaction, ApiError> {
        self.result
            .clone()
            .map_err(|message| ApiError::invalid(message))
    }
}
