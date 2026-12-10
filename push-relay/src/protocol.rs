//! Clean-room canonical encodings and request validation.
//!
//! The relay deliberately does not depend on the `raemote` crate (which would
//! pull in iroh). These helpers are validated against the same frozen vectors
//! as the server and the iOS client.

use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Relay signature prefix.
pub const SIGNATURE_PREFIX: &str = "raemote-push-v1";
/// Enrollment signature prefix.
#[allow(dead_code)]
pub const ENROLL_PREFIX: &str = "raemote-enroll-v1";
/// APNs regular payload limit.
pub const MAX_APNS_PAYLOAD_BYTES: usize = 4096;
/// Maximum accepted TTL / `exp` distance into the future.
pub const MAX_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;
/// Maximum accepted request body.
pub const MAX_BODY_BYTES: usize = 8 * 1024;

/// Encrypted push request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushBody {
    /// Envelope version.
    pub v: u8,
    /// Message UUID.
    pub id: String,
    /// Relay device id.
    pub device_id: String,
    /// AES key id.
    pub key_id: String,
    /// Base64url AES-GCM nonce.
    pub nonce: String,
    /// Base64url ciphertext + tag.
    pub ct: String,
    /// Unix expiry.
    pub exp: u64,
    /// Optional collapse id, before namespacing.
    pub collapse: Option<String>,
    /// Only `normal` in v1.
    pub priority: String,
}

/// Strict unpadded base64url decoding.
pub fn b64_decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| anyhow::anyhow!("invalid base64url"))
}

/// Unpadded base64url encoding.
#[allow(dead_code)]
pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Whether a string is non-empty lowercase hex.
pub fn is_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict lowercase-hex decoding.
pub fn decode_lower_hex(value: &str) -> Result<Vec<u8>> {
    if !is_lower_hex(value) || !value.len().is_multiple_of(2) {
        bail!("invalid lowercase hex");
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// SHA-256 lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Canonical signed request string.
pub fn request_canonical(
    node: &str,
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
    body: &[u8],
) -> String {
    format!(
        "{SIGNATURE_PREFIX}\n{node}\n{method}\n{path}\n{timestamp}\n{nonce}\n{}",
        sha256_hex(body)
    )
}

/// Canonical enrollment string.
#[allow(dead_code)]
pub fn enrollment_canonical(node: &str, timestamp: u64, nonce: &str) -> String {
    format!("{ENROLL_PREFIX}\n{node}\n{timestamp}\n{nonce}")
}

/// Validate an APNs token (hex, opaque length).
pub fn normalize_apns_token(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() < 2 || value.len() > 400 || !value.len().is_multiple_of(2) {
        bail!("APNs token must be hex and at most 200 bytes");
    }
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("APNs token must be hex");
    }
    Ok(value.to_ascii_lowercase())
}

/// Validate an APNs topic/bundle id.
pub fn validate_topic(topic: &str) -> Result<()> {
    if topic.is_empty() || topic.len() > 255 {
        bail!("invalid APNs topic");
    }
    if !topic
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid APNs topic");
    }
    Ok(())
}

/// Validate the encrypted envelope's shape before any APNs work.
pub fn validate_push_body(body: &PushBody, now: u64) -> Result<()> {
    if body.v != 1 {
        bail!("unsupported envelope version");
    }
    validate_uuid(&body.id)?;
    validate_uuid(&body.device_id)?;
    if body.key_id.len() != 16 || !is_lower_hex(&body.key_id) {
        bail!("key_id must be 16 lowercase hex characters");
    }
    if b64_decode(&body.nonce)?.len() != 12 {
        bail!("nonce must be 12 bytes");
    }
    let ciphertext = b64_decode(&body.ct)?;
    if ciphertext.len() < 17 {
        bail!("ciphertext is too short");
    }
    if ciphertext.len() > 3000 {
        bail!("ciphertext is too large");
    }
    if body.exp <= now {
        bail!("envelope has already expired");
    }
    if body.exp > now.saturating_add(MAX_EXPIRY_SECS) {
        bail!("envelope expiry is too far in the future");
    }
    if body.priority != "normal" {
        bail!("unsupported priority");
    }
    if let Some(collapse) = &body.collapse {
        if collapse.is_empty() || collapse.len() > 128 {
            bail!("invalid collapse id");
        }
        if collapse.chars().any(|c| c.is_control()) {
            bail!("invalid collapse id");
        }
    }
    Ok(())
}

/// Validate a UUID in canonical lowercase hyphenated form.
pub fn validate_uuid(value: &str) -> Result<()> {
    if value.len() != 36 {
        bail!("invalid UUID");
    }
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        let hyphen = matches!(index, 8 | 13 | 18 | 23);
        if hyphen {
            if *byte != b'-' {
                bail!("invalid UUID");
            }
        } else if !(byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)) {
            bail!("invalid UUID");
        }
    }
    Ok(())
}

/// Namespace a collapse id to one server and keep it within APNs' 64-byte
/// limit. Two servers using `--collapse build` must not replace each other.
pub fn namespaced_collapse(node: &str, value: &str) -> String {
    let prefix = &node[..node.len().min(8)];
    let mut out = format!("{prefix}-");
    let remaining = 64usize.saturating_sub(out.len());
    if value.len() <= remaining {
        out.push_str(value);
        return out;
    }
    // Long values become a stable hash rather than a lossy prefix that could
    // collide with a different long value sharing a prefix.
    out.push_str(&sha256_hex(value.as_bytes())[..32]);
    out
}

/// Build the APNs payload. The relay only knows the ciphertext metadata.
pub fn apns_payload(node: &str, body: &PushBody) -> Vec<u8> {
    let thread = format!("raemote.{}", &node[..node.len().min(8)]);
    let payload = serde_json::json!({
        "aps": {
            "alert": { "title": "Raemote", "body": "New notification" },
            "mutable-content": 1,
            "sound": "default",
            "thread-id": thread,
        },
        "raemote": {
            "v": body.v,
            "id": body.id,
            "node": node,
            "device_id": body.device_id,
            "key_id": body.key_id,
            "nonce": body.nonce,
            "ct": body.ct,
            "exp": body.exp,
        }
    });
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_signature_vector_verifies() {
        let body = r#"{"v":1,"id":"7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e","device_id":"8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10","key_id":"a1b2c3d4e5f60708","nonce":"EBESExQVFhcYGRob","ct":"75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q","exp":1760003600,"collapse":null,"priority":"normal"}"#;
        assert_eq!(
            sha256_hex(body.as_bytes()),
            "e61d54d52a613563b978c33bfeb279f549e2cc952c33e31905ccf96ae8c62485"
        );
        let node = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
        let canonical = request_canonical(
            node,
            "POST",
            "/v1/push",
            1_760_000_000,
            "EBESExQVFhcYGRob",
            body.as_bytes(),
        );
        let public = ed25519_dalek::VerifyingKey::from_bytes(
            &decode_lower_hex(node).unwrap().try_into().unwrap(),
        )
        .unwrap();
        let signature = b64_decode(
            "xBl_lS3AHRahEOZbG5XAw2UyogTy0_yx6Um9XO86J2R6a7jmGYG-eS4z2p9FiIH-83ymjWMUz_oFrGNx5VXVDg",
        )
        .unwrap();
        public
            .verify_strict(
                canonical.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature.try_into().unwrap()),
            )
            .unwrap();
    }

    #[test]
    fn collapse_is_namespaced_and_bounded() {
        let node = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
        assert_eq!(namespaced_collapse(node, "build"), "03a107bf-build");
        let long = namespaced_collapse(node, &"x".repeat(200));
        assert!(long.len() <= 64);
        assert_ne!(
            long,
            namespaced_collapse(node, &format!("{}y", "x".repeat(199)))
        );
    }

    #[test]
    fn push_body_rejects_expired_and_oversized_metadata() {
        let body = PushBody {
            v: 1,
            id: "7c0b83b2-9a1d-4b2e-8f3a-2f6d1f4b5c6e".into(),
            device_id: "8b0d6b1e-4a2f-4f5b-9b3e-2a5c1f7d9e10".into(),
            key_id: "a1b2c3d4e5f60708".into(),
            nonce: "EBESExQVFhcYGRob".into(),
            ct: "75QDLOR2mZDuEBh9_BGGlrs3cKOA3Z_gOvRtWOKpBwqYaIqSrgBKUeXx5b0Sd0xE3MfFdUHEqF3eWPMbVDKdiE6PTSLv1VCrgzXSJGC3ULNYgM8srDYvb_ViOphVIeTut8u6CHohUEZqu9HYuq9VqQSaHxAhYLDQIuxTR7fNTC687FQoFxsWbuAxysA1yVy_LlJbtwK57i5Z3Q".into(),
            exp: 1_760_003_600,
            collapse: None,
            priority: "normal".into(),
        };
        validate_push_body(&body, 1_760_000_000).unwrap();
        assert!(validate_push_body(&body, 1_760_003_601).is_err());
        let mut future = body;
        future.exp = 1_760_000_000 + MAX_EXPIRY_SECS + 1;
        assert!(validate_push_body(&future, 1_760_000_000).is_err());
    }
}
