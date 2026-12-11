//! The versioned push envelope and its canonical encodings.
//!
//! This module is deliberately pure: it has no iroh, network, or filesystem
//! dependencies. The server encrypts here, the iOS notification service
//! extension decrypts the same bytes, and the relay signs the same canonical
//! request string. The golden vectors in the design document are reproduced
//! in the tests below so a change to field order, newlines, or base64 handling
//! fails loudly.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Prefix of the AES-GCM associated data string.
pub const ENVELOPE_AAD_PREFIX: &str = "raemote-envelope-v1";
/// Prefix of the Ed25519 relay-request signature string.
pub const RELAY_SIGNATURE_PREFIX: &str = "raemote-push-v1";
/// Prefix of the self-service server-enrollment signature string.
pub const ENROLL_SIGNATURE_PREFIX: &str = "raemote-enroll-v1";
/// The only envelope/plaintext version this build understands.
pub const PROTOCOL_VERSION: u8 = 1;
/// Upper bound for the compact plaintext before encryption.
pub const MAX_PLAINTEXT_BYTES: usize = 2560;
/// APNs regular notification payload limit.
pub const MAX_APNS_PAYLOAD_BYTES: usize = 4096;
/// Shortest accepted notification TTL.
pub const MIN_TTL_SECS: u64 = 60;
/// Longest accepted notification TTL (the relay may be stricter).
pub const MAX_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Default TTL when the caller does not choose one.
pub const DEFAULT_TTL_SECS: u64 = 60 * 60;

/// APNs environment a device token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushEnvironment {
    /// Sandbox APNs (Debug builds).
    Development,
    /// Production APNs (TestFlight and App Store builds).
    Production,
}

impl std::fmt::Display for PushEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Development => "development",
            Self::Production => "production",
        })
    }
}

/// Where a tap on the notification should land.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum NotifyTarget {
    /// Open the paired server's detail screen.
    Server,
    /// Open a discovered web app, optionally at a same-origin path.
    App {
        /// Catalog name of the app.
        name: String,
        /// Same-origin path inside the app.
        path: String,
    },
    /// Start or resume an SSH session.
    Ssh {
        /// Optional username. Never a password or key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
    },
}

/// Decrypted notification content. The relay never sees this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plaintext {
    /// Plaintext format version.
    pub v: u8,
    /// Notification title.
    pub title: String,
    /// Notification body.
    pub content: String,
    /// Unix creation time, supplied by the server.
    pub created_at: u64,
    /// Ask the notification service extension to hide the preview.
    #[serde(default)]
    pub private: bool,
    /// Optional tap destination. Absence means "open server detail".
    #[serde(default)]
    pub target: Option<NotifyTarget>,
}

/// The signed, encrypted request sent to the relay.
///
/// Field order is part of the wire format: the signing test vector signs this
/// exact compact serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Envelope version.
    pub v: u8,
    /// Message UUID, also the relay idempotency key.
    pub id: String,
    /// Relay-assigned device id.
    pub device_id: String,
    /// Identifier of the AES key used for this message.
    pub key_id: String,
    /// Base64url AES-GCM nonce.
    pub nonce: String,
    /// Base64url ciphertext with the 16-byte tag appended.
    pub ct: String,
    /// Unix expiry. The notification is discarded after this time.
    pub exp: u64,
    /// Optional APNs collapse id, before relay namespacing.
    pub collapse: Option<String>,
    /// Delivery priority. Only `normal` exists in v1.
    pub priority: String,
}

/// The fields bound into the AES-GCM associated data.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeAad<'a> {
    /// Message id.
    pub id: &'a str,
    /// Server node id, lowercase hex.
    pub node: &'a str,
    /// Relay device id.
    pub device_id: &'a str,
    /// AES key id.
    pub key_id: &'a str,
    /// Base64url nonce.
    pub nonce: &'a str,
    /// Unix expiry.
    pub exp: u64,
}

impl EnvelopeAad<'_> {
    /// Build the exact AAD bytes. There is no trailing newline.
    pub fn canonical(&self) -> String {
        format!(
            "{ENVELOPE_AAD_PREFIX}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.id, self.node, self.device_id, self.key_id, self.nonce, self.exp
        )
    }
}

/// Encode bytes as unpadded base64url.
pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode strict unpadded base64url.
///
/// Padding, `+`, `/`, whitespace, and non-canonical trailing bits are
/// rejected by the `base64` engine.
pub fn b64_decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .with_context(|| "invalid base64url (expected unpadded url-safe base64)")
}

/// Whether a string is lowercase hexadecimal.
pub fn is_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decode strict lowercase hexadecimal.
pub fn decode_lower_hex(value: &str) -> Result<Vec<u8>> {
    if !is_lower_hex(value) || !value.len().is_multiple_of(2) {
        bail!("invalid lowercase hex value");
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .context("invalid hex digit")? as u8;
        let lo = (pair[1] as char)
            .to_digit(16)
            .context("invalid hex digit")? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Encode bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// SHA-256 of the exact bytes, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// The canonical string signed for a relay request.
pub fn request_canonical(
    node: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
    body: &[u8],
) -> String {
    format!(
        "{RELAY_SIGNATURE_PREFIX}\n{node}\n{method}\n{path}\n{timestamp}\n{nonce}\n{}",
        sha256_hex(body)
    )
}

/// The canonical string signed for self-service server enrollment.
pub fn enrollment_canonical(node: &str, timestamp: u64, nonce: &str) -> String {
    format!("{ENROLL_SIGNATURE_PREFIX}\n{node}\n{timestamp}\n{nonce}")
}

/// Decode an AES key from base64url and require exactly 32 bytes.
pub fn decode_key(value: &str) -> Result<[u8; 32]> {
    let bytes = b64_decode(value)?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("AES key must be 32 bytes, got {len}"))
}

/// Parse and validate a 12-byte nonce from base64url.
pub fn decode_nonce(value: &str) -> Result<[u8; 12]> {
    let bytes = b64_decode(value)?;
    if bytes.len() != 12 {
        bail!("AES-GCM nonce must be 12 bytes");
    }
    Ok(bytes.try_into().expect("length checked"))
}

/// Validate a key id: exactly eight random bytes as lowercase hex.
pub fn validate_key_id(value: &str) -> Result<()> {
    if value.len() != 16 || !is_lower_hex(value) {
        bail!("key_id must be 16 lowercase hex characters");
    }
    Ok(())
}

/// Validate a path that will be opened by the iOS app.
///
/// The path must stay inside the named app: no scheme, no protocol-relative
/// prefix, no `..` traversal, no control characters, and no percent-encoded
/// separators that could smuggle either through a later decode.
pub fn validate_app_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        bail!("path must start with '/'");
    }
    if path.starts_with("//") {
        bail!("path must not be protocol-relative");
    }
    if path.len() > 2048 {
        bail!("path is too long");
    }
    if path.chars().any(|c| c.is_control()) {
        bail!("path contains a control character");
    }
    if path.split('/').any(|part| part == "..") || path.contains("..") {
        bail!("path must not contain '..'");
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("://")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        bail!("path contains an encoded separator or a scheme");
    }
    Ok(())
}

/// Validate a username accepted for an SSH tap target.
pub fn validate_username(user: &str) -> Result<()> {
    if user.is_empty() || user.len() > 64 {
        bail!("username must be 1-64 characters");
    }
    if user.starts_with('-') {
        bail!("username must not start with '-'");
    }
    if !user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("username contains unsupported characters");
    }
    Ok(())
}

/// Validate a collapse id before the relay namespaces it.
pub fn validate_collapse(value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("collapse id must not be empty");
    }
    if value.len() > 128 {
        bail!("collapse id is too long");
    }
    if value.chars().any(|c| c.is_control()) {
        bail!("collapse id contains a control character");
    }
    Ok(())
}

/// Encrypt one notification with a caller-supplied nonce.
///
/// The nonce exists as a parameter only so the golden vector can be reproduced
/// deterministically; production callers use [`encrypt`].
pub fn encrypt_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &EnvelopeAad<'_>,
    plaintext: &Plaintext,
) -> Result<Vec<u8>> {
    if plaintext.v != PROTOCOL_VERSION {
        bail!("unsupported plaintext version {}", plaintext.v);
    }
    let bytes = serde_json::to_vec(plaintext).context("serialize notification plaintext")?;
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        bail!(
            "notification plaintext is {} bytes; the limit is {} bytes",
            bytes.len(),
            MAX_PLAINTEXT_BYTES
        );
    }
    let cipher = Aes256Gcm::new_from_slice(key).context("invalid AES-256 key")?;
    let aad_bytes = aad.canonical();
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &bytes,
                aad: aad_bytes.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-GCM encryption failed"))
}

/// Encrypt one notification using the nonce already bound into the AAD.
///
/// The nonce is part of the authenticated data and is sent to the phone in the
/// envelope. Generating a second random nonce here would encrypt with a value
/// the receiver never sees, so every notification would fail authentication.
pub fn encrypt(key: &[u8; 32], aad: &EnvelopeAad<'_>, plaintext: &Plaintext) -> Result<Vec<u8>> {
    let nonce = decode_nonce(aad.nonce)?;
    encrypt_with_nonce(key, &nonce, aad, plaintext)
}

/// Decrypt one notification, verifying the associated data and tag.
pub fn decrypt(key: &[u8; 32], aad: &EnvelopeAad<'_>, ciphertext: &[u8]) -> Result<Plaintext> {
    let cipher = Aes256Gcm::new_from_slice(key).context("invalid AES-256 key")?;
    let aad_bytes = aad.canonical();
    let nonce = decode_nonce(aad.nonce)?;
    let bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: aad_bytes.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("notification authentication failed"))?;
    let plaintext: Plaintext =
        serde_json::from_slice(&bytes).context("parse decrypted notification")?;
    if plaintext.v != PROTOCOL_VERSION {
        bail!("unsupported plaintext version {}", plaintext.v);
    }
    Ok(plaintext)
}

/// Fresh random AES-GCM nonce in base64url form.
pub fn new_nonce() -> String {
    b64_encode(&rand::random::<[u8; 12]>())
}

/// Fresh message UUID.
pub fn new_message_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Estimate the APNs payload size for an envelope. The relay is the final
/// authority, but the CLI should fail before spending a round trip.
pub fn estimated_apns_payload_size(node: &str, envelope: &Envelope) -> usize {
    let payload = serde_json::json!({
        "aps": {
            "alert": { "title": "Raemote", "body": "New notification" },
            "mutable-content": 1,
            "sound": "default",
            "thread-id": format!("raemote.{}", node.chars().take(8).collect::<String>()),
        },
        "raemote": {
            "v": envelope.v,
            "id": envelope.id,
            "node": node,
            "device_id": envelope.device_id,
            "key_id": envelope.key_id,
            "nonce": envelope.nonce,
            "ct": envelope.ct,
            "exp": envelope.exp,
        }
    });
    serde_json::to_vec(&payload)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use ed25519_dalek::Verifier as _;

    const KEY_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    const NODE: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const ID: &str = "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e";
    const DEVICE_ID: &str = "8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10";
    const KEY_ID: &str = "a1b2c3d4e5f60708";
    const NONCE_B64: &str = "EBESExQVFhcYGRob";
    const EXP: u64 = 1_760_003_600;
    const CIPHERTEXT_B64: &str = "75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q";
    const PLAINTEXT_JSON: &str = r#"{"v":1,"title":"Hello","content":"world","created_at":1760000000,"private":false,"target":{"kind":"app","name":"jellyfin","path":"/home"}}"#;
    const BODY_JSON: &str = r#"{"v":1,"id":"7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e","device_id":"8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10","key_id":"a1b2c3d4e5f60708","nonce":"EBESExQVFhcYGRob","ct":"75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q","exp":1760003600,"collapse":null,"priority":"normal"}"#;

    fn aad() -> EnvelopeAad<'static> {
        EnvelopeAad {
            id: ID,
            node: NODE,
            device_id: DEVICE_ID,
            key_id: KEY_ID,
            nonce: NONCE_B64,
            exp: EXP,
        }
    }

    fn plaintext() -> Plaintext {
        Plaintext {
            v: 1,
            title: "Hello".into(),
            content: "world".into(),
            created_at: 1_760_000_000,
            private: false,
            target: Some(NotifyTarget::App {
                name: "jellyfin".into(),
                path: "/home".into(),
            }),
        }
    }

    fn envelope() -> Envelope {
        Envelope {
            v: 1,
            id: ID.into(),
            device_id: DEVICE_ID.into(),
            key_id: KEY_ID.into(),
            nonce: NONCE_B64.into(),
            ct: CIPHERTEXT_B64.into(),
            exp: EXP,
            collapse: None,
            priority: "normal".into(),
        }
    }

    #[test]
    fn aad_matches_the_frozen_vector() {
        let aad = aad().canonical();
        assert_eq!(aad.len(), 203);
        assert_eq!(
            sha256_hex(aad.as_bytes()),
            "397f96494f171e21d3ade1bc278229a34133bc2cc3a00034b8a6babd44f0f760"
        );
    }

    #[test]
    fn plaintext_and_ciphertext_match_the_frozen_vector() {
        assert_eq!(serde_json::to_string(&plaintext()).unwrap(), PLAINTEXT_JSON);
        let key_bytes: [u8; 32] = decode_lower_hex(KEY_HEX).unwrap().try_into().unwrap();
        let nonce: [u8; 12] = decode_lower_hex("101112131415161718191a1b")
            .unwrap()
            .try_into()
            .unwrap();
        let got = encrypt_with_nonce(&key_bytes, &nonce, &aad(), &plaintext()).unwrap();
        assert_eq!(b64_encode(&got), CIPHERTEXT_B64);
    }

    #[test]
    fn frozen_ciphertext_decrypts_with_the_right_aad_only() {
        let key_bytes: [u8; 32] = decode_lower_hex(KEY_HEX).unwrap().try_into().unwrap();
        let ct = b64_decode(CIPHERTEXT_B64).unwrap();
        assert_eq!(decrypt(&key_bytes, &aad(), &ct).unwrap(), plaintext());

        let mut wrong = aad();
        wrong.device_id = "00000000-0000-0000-0000-000000000000";
        assert!(decrypt(&key_bytes, &wrong, &ct).is_err());
    }

    #[test]
    fn encrypt_uses_the_nonce_bound_into_the_aad() {
        let key_bytes: [u8; 32] = decode_lower_hex(KEY_HEX).unwrap().try_into().unwrap();
        let ct = encrypt(&key_bytes, &aad(), &plaintext()).unwrap();
        assert_eq!(decrypt(&key_bytes, &aad(), &ct).unwrap(), plaintext());
    }

    #[test]
    fn body_serialization_and_signature_match_the_frozen_vector() {
        let body = serde_json::to_vec(&envelope()).unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), BODY_JSON);
        assert_eq!(
            sha256_hex(&body),
            "e61d54d52a613563b978c33bfeb279f549e2cc952c33e31905ccf96ae8c62485"
        );
        let canonical =
            request_canonical(NODE, "POST", "/v1/push", 1_760_000_000, NONCE_B64, &body);
        assert_eq!(
            canonical,
            "raemote-push-v1\n\
             03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8\n\
             POST\n\
             /v1/push\n\
             1760000000\n\
             EBESExQVFhcYGRob\n\
             e61d54d52a613563b978c33bfeb279f549e2cc952c33e31905ccf96ae8c62485"
        );

        let seed =
            decode_lower_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let signing =
            ed25519_dalek::SigningKey::from_bytes(&seed.try_into().expect("32-byte seed"));
        let sig = signing.sign(canonical.as_bytes());
        assert_eq!(
            hex_encode(&sig.to_bytes()),
            "c4197f952dc01d16a110e65b1b95c0c36532a204f2d3fcb1e949bd5cef3a27647a6bb8e61981be792e33da9f458881fef37ca68d6314cffa05ac6371e555d50e"
        );
        let public = ed25519_dalek::VerifyingKey::from_bytes(
            &decode_lower_hex(NODE).unwrap().try_into().unwrap(),
        )
        .unwrap();
        public.verify(canonical.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn strict_base64_rejects_padding_and_standard_alphabet() {
        assert!(b64_decode("EBESExQVFhcYGRob").is_ok());
        assert!(b64_decode("EBESExQVFhcYGRob=").is_err());
        assert!(b64_decode("++//").is_err());
        assert!(b64_decode("EBESExQVFhcYGRob\n").is_err());
    }

    #[test]
    fn path_and_username_validation() {
        for path in ["/", "/home", "/a/b?x=1"] {
            validate_app_path(path).unwrap();
        }
        for path in [
            "home",
            "//evil",
            "/../etc",
            "/%2e%2e/etc",
            "/a://b",
            "/a\nb",
        ] {
            assert!(
                validate_app_path(path).is_err(),
                "{path} should be rejected"
            );
        }
        validate_username("leo").unwrap();
        for user in ["", "-oProxyCommand=x", "a b", "a/b"] {
            assert!(
                validate_username(user).is_err(),
                "{user:?} should be rejected"
            );
        }
    }
}
