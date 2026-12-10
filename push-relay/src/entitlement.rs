//! Apple entitlement verification boundary.
//!
//! App Store Server Notifications V2 arrive as a JWS whose header carries an
//! X.509 chain. We verify that chain against Apple Root CA - G3, check the
//! App Store leaf/intermediate marker extensions, verify the ES256 signature,
//! and only then inspect the transaction payload. Shipping the unconfigured
//! adapter deliberately fails closed: a deployment cannot accidentally grant
//! premium from an unverified payload.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::parse_x509_pem;

use crate::apns::Environment;
use crate::error::ApiError;
use crate::protocol::hex_encode;

const APPLE_ROOT_CA_G3_PEM: &str = include_str!("../assets/AppleRootCA-G3.pem");
const APPLE_ROOT_CA_G3_SHA256: &str =
    "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";
const APP_STORE_LEAF_OID: &str = "1.2.840.113635.100.6.11.1";
const APPLE_WWDR_INTERMEDIATE_OID: &str = "1.2.840.113635.100.6.2.1";
const MAX_JWS_BYTES: usize = 256 * 1024;

/// One verified App Store transaction or notification.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifiedTransaction {
    /// App Store notification UUID, or a synthetic id for a direct purchase.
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

    /// Verify a StoreKit 2 `jwsRepresentation` for a direct purchase/restore.
    ///
    /// The default is fail-closed so an implementation cannot accidentally
    /// grant entitlements from an unverified client payload.
    async fn verify_purchase(
        &self,
        _signed_transaction: &str,
    ) -> Result<VerifiedTransaction, ApiError> {
        Err(ApiError::unavailable(
            "apple_purchase_verification_unconfigured",
            "App Store purchase verification is not configured on this relay",
        ))
    }
}

/// Production verifier for App Store Server Notifications V2.
///
/// `bundle_ids` is normally the same allowlist as the APNs topics. `environment`
/// is the relay's APNs environment, so a production relay rejects sandbox
/// transactions and a development relay rejects production ones.
pub struct ConfiguredAppleVerifier {
    root_der: Vec<u8>,
    bundle_ids: Vec<String>,
    product_ids: Vec<String>,
    environment: Environment,
}

impl ConfiguredAppleVerifier {
    /// Build a verifier with Apple's pinned G3 root certificate.
    pub fn new(
        bundle_ids: Vec<String>,
        product_ids: Vec<String>,
        environment: Environment,
    ) -> Result<Self> {
        let (_, pem) = parse_x509_pem(APPLE_ROOT_CA_G3_PEM.as_bytes())
            .map_err(|_| anyhow::anyhow!("embedded Apple root certificate is not valid PEM"))?;
        let fingerprint = hex_encode(&Sha256::digest(&pem.contents));
        if fingerprint != APPLE_ROOT_CA_G3_SHA256 {
            bail!("embedded Apple root certificate has an unexpected fingerprint");
        }
        Self::with_trust_root(pem.contents, bundle_ids, product_ids, environment)
    }

    fn with_trust_root(
        root_der: Vec<u8>,
        bundle_ids: Vec<String>,
        product_ids: Vec<String>,
        environment: Environment,
    ) -> Result<Self> {
        let bundle_ids = normalize_allowlist("bundle id", bundle_ids)?;
        let product_ids = normalize_allowlist("product id", product_ids)?;
        let root = parse_certificate(&root_der)
            .context("the configured Apple trust root is not an X.509 certificate")?;
        if !root.validity().is_valid() {
            bail!("the configured Apple trust root is expired");
        }
        if root.issuer() != root.subject() || root.verify_signature(None).is_err() {
            bail!("the configured Apple trust root is not self-signed");
        }
        Ok(Self {
            root_der,
            bundle_ids,
            product_ids,
            environment,
        })
    }

    /// Verify one outer notification JWS and its inner transaction JWS.
    fn verify_notification(&self, signed_payload: &str) -> Result<VerifiedTransaction, ApiError> {
        let outer: NotificationPayload = self.decode_signed_json(signed_payload)?;
        if outer.version != "2.0" {
            return Err(reject("unsupported App Store notification version"));
        }
        let notification_uuid = normalize_uuid(&outer.notification_uuid, "notificationUUID")?;
        let data = outer
            .data
            .ok_or_else(|| reject("App Store notification has no data"))?;

        if !self
            .bundle_ids
            .iter()
            .any(|allowed| allowed == &data.bundle_id)
        {
            return Err(reject("App Store notification has an unknown bundle id"));
        }
        let expected_environment = match self.environment {
            Environment::Development => "Sandbox",
            Environment::Production => "Production",
        };
        if data.environment != expected_environment {
            return Err(reject(
                "App Store notification environment does not match this relay",
            ));
        }

        let transaction: TransactionPayload =
            self.decode_signed_json(&data.signed_transaction_info)?;
        if transaction.bundle_id != data.bundle_id {
            return Err(reject(
                "transaction bundle id does not match its notification",
            ));
        }
        if transaction
            .environment
            .as_deref()
            .is_some_and(|value| value != expected_environment)
        {
            return Err(reject("transaction environment does not match this relay"));
        }
        if !self
            .product_ids
            .iter()
            .any(|allowed| allowed == &transaction.product_id)
        {
            return Err(reject("transaction has an unknown product id"));
        }
        validate_identifier("transactionId", &transaction.transaction_id)?;
        validate_identifier(
            "originalTransactionId",
            &transaction.original_transaction_id,
        )?;

        let transaction_account = transaction
            .app_account_token
            .as_deref()
            .map(|value| normalize_uuid(value, "appAccountToken"))
            .transpose()?;
        let renewal_account = match data.signed_renewal_info.as_deref() {
            Some(signed) => {
                let renewal: RenewalInfoPayload = self.decode_signed_json(signed)?;
                renewal
                    .app_account_token
                    .as_deref()
                    .map(|value| normalize_uuid(value, "appAccountToken"))
                    .transpose()?
            }
            None => None,
        };
        if transaction_account.is_some()
            && renewal_account.is_some()
            && transaction_account != renewal_account
        {
            return Err(reject(
                "transaction and renewal info disagree on the account token",
            ));
        }
        let account_id = transaction_account
            .or(renewal_account)
            .ok_or_else(|| reject("transaction has no appAccountToken"))?;

        Ok(VerifiedTransaction {
            notification_uuid,
            notification_type: outer.notification_type,
            subtype: outer.notification_subtype,
            environment: data.environment,
            original_transaction_id: transaction.original_transaction_id,
            transaction_id: transaction.transaction_id,
            account_id,
            product_id: transaction.product_id,
            expires_date_ms: transaction.expires_date,
            revocation_date_ms: transaction.revocation_date,
        })
    }

    fn verify_purchase_transaction(
        &self,
        signed_transaction: &str,
    ) -> Result<VerifiedTransaction, ApiError> {
        let transaction: TransactionPayload = self.decode_signed_json(signed_transaction)?;
        if !self
            .bundle_ids
            .iter()
            .any(|allowed| allowed == &transaction.bundle_id)
        {
            return Err(reject("purchase has an unknown bundle id"));
        }
        let expected_environment = match self.environment {
            Environment::Development => "Sandbox",
            Environment::Production => "Production",
        };
        if transaction
            .environment
            .as_deref()
            .is_some_and(|value| value != expected_environment)
        {
            return Err(reject("purchase environment does not match this relay"));
        }
        if !self
            .product_ids
            .iter()
            .any(|allowed| allowed == &transaction.product_id)
        {
            return Err(reject("purchase has an unknown product id"));
        }
        if transaction
            .r#type
            .as_deref()
            .is_some_and(|value| value != "Auto-Renewable Subscription")
        {
            return Err(reject("purchase is not an auto-renewable subscription"));
        }
        if transaction
            .in_app_ownership_type
            .as_deref()
            .is_some_and(|value| value == "FAMILY_SHARED")
        {
            return Err(reject("Family Sharing purchases are not supported"));
        }
        if transaction.revocation_date.is_some() {
            return Err(reject("purchase has been revoked"));
        }
        let expires = transaction
            .expires_date
            .ok_or_else(|| reject("purchase has no expiry"))?;
        if expires <= (crate::db::now_unix() as i64) * 1000 {
            return Err(reject("purchase has already expired"));
        }
        validate_identifier("transactionId", &transaction.transaction_id)?;
        validate_identifier(
            "originalTransactionId",
            &transaction.original_transaction_id,
        )?;
        let account_id = transaction
            .app_account_token
            .as_deref()
            .ok_or_else(|| reject("purchase has no appAccountToken"))
            .and_then(|value| normalize_uuid(value, "appAccountToken"))?;
        Ok(VerifiedTransaction {
            notification_uuid: format!("purchase-{}", transaction.transaction_id),
            notification_type: "SUBSCRIBED".into(),
            subtype: None,
            environment: expected_environment.into(),
            original_transaction_id: transaction.original_transaction_id,
            transaction_id: transaction.transaction_id,
            account_id,
            product_id: transaction.product_id,
            expires_date_ms: Some(expires),
            revocation_date_ms: None,
        })
    }

    fn decode_signed_json<T: DeserializeOwned>(&self, token: &str) -> Result<T, ApiError> {
        let value = self.verify_jws(token)?;
        serde_json::from_value(value).map_err(|_| reject("signed payload has an unexpected shape"))
    }

    fn verify_jws(&self, token: &str) -> Result<Value, ApiError> {
        if token.len() > MAX_JWS_BYTES {
            return Err(reject("signed payload is too large"));
        }
        let mut parts = token.split('.');
        let (Some(header_part), Some(payload_part), Some(signature_part), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(reject("signed payload is not a compact JWS"));
        };
        let header: JwsHeader = serde_json::from_slice(&decode_segment(header_part)?)
            .map_err(|_| reject("JWS header is not valid JSON"))?;
        if header.alg != "ES256" {
            return Err(reject("JWS uses an unsupported algorithm"));
        }
        if header
            .crit
            .as_ref()
            .is_some_and(|critical| !critical.is_empty())
        {
            return Err(reject("JWS has unsupported critical headers"));
        }
        if header.x5c.len() < 2 || header.x5c.len() > 3 {
            return Err(reject("JWS does not carry an Apple certificate chain"));
        }
        let mut chain = Vec::with_capacity(header.x5c.len());
        for certificate in &header.x5c {
            chain.push(
                BASE64_STANDARD
                    .decode(certificate)
                    .map_err(|_| reject("JWS certificate is not valid base64"))?,
            );
        }
        let signature = URL_SAFE_NO_PAD
            .decode(signature_part)
            .map_err(|_| reject("JWS signature is not valid base64url"))?;
        if signature.len() != 64 {
            return Err(reject("JWS signature has the wrong length"));
        }
        let signed = format!("{header_part}.{payload_part}");
        self.verify_chain(&chain, signed.as_bytes(), &signature)?;

        serde_json::from_slice(&decode_segment(payload_part)?)
            .map_err(|_| reject("JWS payload is not valid JSON"))
    }

    fn verify_chain(
        &self,
        chain: &[Vec<u8>],
        signed: &[u8],
        signature: &[u8],
    ) -> Result<(), ApiError> {
        let root = parse_certificate(&self.root_der)
            .map_err(|_| reject("configured Apple trust root is invalid"))?;
        let leaf =
            parse_certificate(&chain[0]).map_err(|_| reject("JWS leaf certificate is invalid"))?;
        let intermediate = parse_certificate(&chain[1])
            .map_err(|_| reject("JWS intermediate certificate is invalid"))?;
        if let Some(extra) = chain.get(2)
            && extra.as_slice() != self.root_der.as_slice()
        {
            return Err(reject("JWS chain does not end at the pinned Apple root"));
        }

        if !root.validity().is_valid()
            || !intermediate.validity().is_valid()
            || !leaf.validity().is_valid()
        {
            return Err(reject("JWS certificate chain is expired or not yet valid"));
        }
        if leaf.issuer() != intermediate.subject() || intermediate.issuer() != root.subject() {
            return Err(reject(
                "JWS certificate chain does not link to the pinned root",
            ));
        }
        if !certificate_is_ca(&intermediate) {
            return Err(reject("JWS intermediate is not a CA certificate"));
        }
        if !has_extension(&leaf, APP_STORE_LEAF_OID)
            || !has_extension(&intermediate, APPLE_WWDR_INTERMEDIATE_OID)
        {
            return Err(reject("JWS certificate lacks an Apple marker extension"));
        }
        intermediate
            .verify_signature(Some(root.public_key()))
            .map_err(|_| reject("JWS intermediate is not signed by the pinned root"))?;
        leaf.verify_signature(Some(intermediate.public_key()))
            .map_err(|_| reject("JWS leaf is not signed by its intermediate"))?;

        let verifying_key =
            VerifyingKey::from_sec1_bytes(&leaf.public_key().subject_public_key.data)
                .map_err(|_| reject("JWS leaf key is not a P-256 key"))?;
        let signature = P256Signature::from_slice(signature)
            .map_err(|_| reject("JWS signature is malformed"))?;
        verifying_key
            .verify(signed, &signature)
            .map_err(|_| reject("JWS signature is invalid"))
    }
}

fn normalize_allowlist(kind: &str, values: Vec<String>) -> Result<Vec<String>> {
    if values.is_empty() {
        bail!("at least one {kind} is required");
    }
    let mut out = Vec::new();
    for value in values {
        let value = value.trim().to_string();
        if value.is_empty()
            || value.len() > 255
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            bail!("invalid {kind}");
        }
        if !out.iter().any(|existing| existing == &value) {
            out.push(value);
        }
    }
    Ok(out)
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rest, certificate) =
        parse_x509_certificate(der).map_err(|_| anyhow::anyhow!("invalid X.509 certificate"))?;
    if !rest.is_empty() {
        bail!("trailing data after X.509 certificate");
    }
    Ok(certificate)
}

fn certificate_is_ca(certificate: &X509Certificate<'_>) -> bool {
    certificate
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|constraints| constraints.value.ca)
}

fn has_extension(certificate: &X509Certificate<'_>, oid: &str) -> bool {
    certificate
        .extensions()
        .iter()
        .any(|extension| extension.oid.to_id_string() == oid)
}

fn decode_segment(value: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| reject("JWS segment is not valid base64url"))
}

fn normalize_uuid(value: &str, field: &str) -> Result<String, ApiError> {
    let parsed =
        uuid::Uuid::parse_str(value).map_err(|_| reject(format!("{field} is not a UUID")))?;
    if parsed.is_nil() {
        return Err(reject(format!("{field} must not be the nil UUID")));
    }
    Ok(parsed.to_string())
}

fn validate_identifier(field: &str, value: &str) -> Result<(), ApiError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(reject(format!("{field} is invalid")));
    }
    Ok(())
}

fn reject(message: impl std::fmt::Display) -> ApiError {
    tracing::warn!(reason = %message, "rejected App Store notification");
    ApiError::invalid("invalid App Store notification")
}

#[async_trait]
impl AppleNotificationVerifier for ConfiguredAppleVerifier {
    async fn verify(&self, signed_payload: &str) -> Result<VerifiedTransaction, ApiError> {
        self.verify_notification(signed_payload)
    }

    async fn verify_purchase(
        &self,
        signed_transaction: &str,
    ) -> Result<VerifiedTransaction, ApiError> {
        self.verify_purchase_transaction(signed_transaction)
    }
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    alg: String,
    x5c: Vec<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationPayload {
    version: String,
    #[serde(rename = "notificationUUID")]
    notification_uuid: String,
    notification_type: String,
    notification_subtype: Option<String>,
    data: Option<NotificationData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationData {
    bundle_id: String,
    environment: String,
    signed_transaction_info: String,
    signed_renewal_info: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransactionPayload {
    transaction_id: String,
    original_transaction_id: String,
    bundle_id: String,
    product_id: String,
    expires_date: Option<i64>,
    revocation_date: Option<i64>,
    app_account_token: Option<String>,
    environment: Option<String>,
    #[serde(default)]
    r#type: Option<String>,
    #[serde(default)]
    in_app_ownership_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RenewalInfoPayload {
    app_account_token: Option<String>,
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
        self.result.clone().map_err(ApiError::invalid)
    }

    async fn verify_purchase(
        &self,
        _signed_transaction: &str,
    ) -> Result<VerifiedTransaction, ApiError> {
        self.result.clone().map_err(ApiError::invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair,
        PKCS_ECDSA_P256_SHA256,
    };
    use serde_json::json;

    const BUNDLE_ID: &str = "top.raemote.connector";
    const PRODUCT_ID: &str = "com.raemote.premium.monthly";
    const ACCOUNT_ID: &str = "22222222-2222-4222-8222-222222222222";

    struct Fixture {
        root_der: Vec<u8>,
        chain: Vec<Vec<u8>>,
        signing_key: SigningKey,
        leaf_has_app_store_oid: bool,
    }

    impl Fixture {
        fn new(leaf_has_app_store_oid: bool) -> Self {
            let mut root_params = params("Raemote Test Root", true);
            root_params.key_usages = Vec::new();
            let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let root_cert = root_params.self_signed(&root_key).unwrap();
            let root_der = root_cert.der().as_ref().to_vec();
            let root_issuer = Issuer::new(root_params, root_key);

            let mut intermediate_params = params("Raemote Test WWDR", true);
            intermediate_params
                .custom_extensions
                .push(custom_extension(APPLE_WWDR_INTERMEDIATE_OID));
            let intermediate_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let intermediate_cert = intermediate_params
                .signed_by(&intermediate_key, &root_issuer)
                .unwrap();
            let intermediate_issuer = Issuer::new(intermediate_params, intermediate_key);

            let mut leaf_params = params("Raemote Test App Store Leaf", false);
            if leaf_has_app_store_oid {
                leaf_params
                    .custom_extensions
                    .push(custom_extension(APP_STORE_LEAF_OID));
            }
            let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let leaf_cert = leaf_params
                .signed_by(&leaf_key, &intermediate_issuer)
                .unwrap();
            let signing_key = SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();

            Self {
                root_der,
                chain: vec![
                    leaf_cert.der().as_ref().to_vec(),
                    intermediate_cert.der().as_ref().to_vec(),
                    root_cert.der().as_ref().to_vec(),
                ],
                signing_key,
                leaf_has_app_store_oid,
            }
        }

        fn verifier(&self, environment: Environment) -> ConfiguredAppleVerifier {
            ConfiguredAppleVerifier::with_trust_root(
                self.root_der.clone(),
                vec![BUNDLE_ID.to_string()],
                vec![PRODUCT_ID.to_string()],
                environment,
            )
            .unwrap()
        }

        fn sign_jws(&self, payload: &Value) -> String {
            let header = json!({
                "alg": "ES256",
                "x5c": self
                    .chain
                    .iter()
                    .map(|certificate| BASE64_STANDARD.encode(certificate))
                    .collect::<Vec<_>>(),
            });
            let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
            let signed = format!("{header}.{payload}");
            let signature: P256Signature = self.signing_key.sign(signed.as_bytes());
            format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
        }

        fn notification(&self, environment: &str, product_id: &str) -> String {
            let transaction = self.sign_jws(&json!({
                "transactionId": "1000000000000001",
                "originalTransactionId": "1000000000000000",
                "bundleId": BUNDLE_ID,
                "productId": product_id,
                "expiresDate": 1_800_000_000_000i64,
                "appAccountToken": ACCOUNT_ID,
                "environment": environment,
            }));
            self.sign_jws(&json!({
                "notificationType": "SUBSCRIBED",
                "notificationUUID": "11111111-1111-4111-8111-111111111111",
                "version": "2.0",
                "signedDate": 1_700_000_000_000i64,
                "data": {
                    "bundleId": BUNDLE_ID,
                    "environment": environment,
                    "signedTransactionInfo": transaction,
                },
            }))
        }
    }

    fn params(common_name: &str, is_ca: bool) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        if is_ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        params
    }

    fn custom_extension(oid: &str) -> CustomExtension {
        let components = oid
            .split('.')
            .map(|part| part.parse::<u64>().unwrap())
            .collect::<Vec<_>>();
        CustomExtension::from_oid_content(&components, vec![0x05, 0x00])
    }

    #[tokio::test]
    async fn verifies_a_well_formed_app_store_notification() {
        let fixture = Fixture::new(true);
        let signed = fixture.notification("Sandbox", PRODUCT_ID);
        let verified = fixture
            .verifier(Environment::Development)
            .verify(&signed)
            .await
            .unwrap();
        assert_eq!(verified.notification_type, "SUBSCRIBED");
        assert_eq!(verified.account_id, ACCOUNT_ID);
        assert_eq!(verified.product_id, PRODUCT_ID);
        assert_eq!(verified.original_transaction_id, "1000000000000000");
        assert_eq!(verified.environment, "Sandbox");
        assert_eq!(verified.expires_date_ms, Some(1_800_000_000_000));
    }

    #[tokio::test]
    async fn verifies_a_direct_storekit_purchase_jws() {
        let fixture = Fixture::new(true);
        let expires = (crate::db::now_unix() as i64 + 3600) * 1000;
        let signed = fixture.sign_jws(&json!({
            "transactionId": "1000000000000001",
            "originalTransactionId": "1000000000000000",
            "bundleId": BUNDLE_ID,
            "productId": PRODUCT_ID,
            "expiresDate": expires,
            "appAccountToken": ACCOUNT_ID,
            "environment": "Sandbox",
            "type": "Auto-Renewable Subscription",
            "inAppOwnershipType": "PURCHASED",
        }));
        let verified = fixture
            .verifier(Environment::Development)
            .verify_purchase(&signed)
            .await
            .unwrap();
        assert_eq!(verified.notification_type, "SUBSCRIBED");
        assert_eq!(verified.account_id, ACCOUNT_ID);
        assert_eq!(verified.expires_date_ms, Some(expires));
    }

    #[tokio::test]
    async fn rejects_a_family_shared_purchase() {
        let fixture = Fixture::new(true);
        let signed = fixture.sign_jws(&json!({
            "transactionId": "1000000000000001",
            "originalTransactionId": "1000000000000000",
            "bundleId": BUNDLE_ID,
            "productId": PRODUCT_ID,
            "expiresDate": (crate::db::now_unix() as i64 + 3600) * 1000,
            "appAccountToken": ACCOUNT_ID,
            "environment": "Sandbox",
            "type": "Auto-Renewable Subscription",
            "inAppOwnershipType": "FAMILY_SHARED",
        }));
        assert!(
            fixture
                .verifier(Environment::Development)
                .verify_purchase(&signed)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_a_tampered_payload() {
        let fixture = Fixture::new(true);
        let signed = fixture.notification("Sandbox", PRODUCT_ID);
        let mut parts = signed.split('.').map(str::to_string).collect::<Vec<_>>();
        let replacement = if parts[1].starts_with('A') { 'B' } else { 'A' };
        parts[1].replace_range(0..1, &replacement.to_string());
        let tampered = parts.join(".");
        let error = fixture
            .verifier(Environment::Development)
            .verify(&tampered)
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[tokio::test]
    async fn rejects_an_untrusted_root() {
        let signed_with = Fixture::new(true);
        let different_root = Fixture::new(true);
        let verifier = ConfiguredAppleVerifier::with_trust_root(
            different_root.root_der,
            vec![BUNDLE_ID.to_string()],
            vec![PRODUCT_ID.to_string()],
            Environment::Development,
        )
        .unwrap();
        let error = verifier
            .verify(&signed_with.notification("Sandbox", PRODUCT_ID))
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[tokio::test]
    async fn rejects_a_leaf_without_the_app_store_oid() {
        let fixture = Fixture::new(false);
        assert!(!fixture.leaf_has_app_store_oid);
        let error = fixture
            .verifier(Environment::Development)
            .verify(&fixture.notification("Sandbox", PRODUCT_ID))
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[tokio::test]
    async fn rejects_an_unknown_product() {
        let fixture = Fixture::new(true);
        let error = fixture
            .verifier(Environment::Development)
            .verify(&fixture.notification("Sandbox", "com.raemote.other"))
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[tokio::test]
    async fn rejects_sandbox_notifications_in_production() {
        let fixture = Fixture::new(true);
        let error = fixture
            .verifier(Environment::Production)
            .verify(&fixture.notification("Sandbox", PRODUCT_ID))
            .await
            .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }
}
