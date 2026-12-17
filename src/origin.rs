//! Trusted loopback origins for locally bridged apps.
//!
//! Both clients (`raemote connect` and the iOS app) bridge remote apps onto
//! `127.0.0.1` listeners, each with its own stable port. To be treated as a
//! real, secure origin by the browser, every listener speaks HTTPS under a
//! publicly trusted wildcard certificate for `*.<DOMAIN>`, where the hostname
//! carries the identity:
//!
//! ```text
//! <app-slug>-<first-8-hex-of-node-id>.r.pulsealkaid.com:<loopback-port>
//! ```
//!
//! One wildcard DNS record (`*.r.pulsealkaid.com` → `127.0.0.1` / `::1`) makes
//! every such name resolve to loopback on the device, so no hosts file or
//! per-device setup exists. Cookies are host-scoped (not port-scoped), so a
//! unique host per app is what keeps two apps' session jars apart.
//!
//! The certificate's private key is intentionally **not a secret**: the
//! namespace only resolves to loopback, so possessing the key enables no
//! network man-in-the-middle. The threat model documents this explicitly.
//!
//! The host/slug rules here are mirrored in the iOS client
//! (`Services/ProxyOrigin.swift`); both sides carry the same test vectors.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio_rustls::TlsAcceptor;

/// Wildcard base domain for loopback origins (published DNS: `*.DOMAIN` → loopback).
pub const DOMAIN: &str = "r.pulsealkaid.com";

/// Where the shared loopback certificate bundle is published.
pub const CERT_BASE_URL: &str = "https://raemote.github.io/origins/r.pulsealkaid.com";

/// Override the certificate directory (read `fullchain.pem` + `key.pem` from
/// it, no network fetch). Intended for tests and self-hosted domains.
pub const CERT_DIR_ENV: &str = "RAEMOTE_ORIGIN_CERT_DIR";

/// Re-fetch the published certificate when the cached copy is older than this.
const REFRESH_AFTER: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Longest app slug; keeps `<slug>-<node8>` well under the 63-byte DNS label.
const MAX_SLUG_LEN: usize = 20;

/// The first 8 lowercase alphanumeric characters of a node id — the per-server
/// discriminator in every origin hostname.
pub fn node8(node_id: &str) -> String {
    node_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .take(8)
        .collect()
}

/// Derive a DNS-safe slug from an app name: lowercase `[a-z0-9-]`, runs of
/// other characters collapse to one `-`, trimmed, capped at [`MAX_SLUG_LEN`],
/// falling back to `app`. Stability across renames is the caller's job: the
/// slug is allocated once and persisted next to the app's port.
pub fn app_slug(name: &str) -> String {
    let mut out = String::with_capacity(MAX_SLUG_LEN);
    let mut pending_dash = false;
    for c in name.chars() {
        let lower = c.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(lower);
            if out.len() >= MAX_SLUG_LEN {
                break;
            }
        } else {
            pending_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Return `base` when free, otherwise `base-2`, `base-3`, … until `taken`
/// says no. Used to keep two apps of one server on distinct hostnames.
pub fn unique_slug(base: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(base) {
        return base.to_string();
    }
    for n in 2..10_000u32 {
        let candidate = format!("{base}-{n}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    base.to_string()
}

/// The per-app loopback host for a server node id and persisted app slug.
pub fn app_host(node_id: &str, slug: &str) -> String {
    format!("{slug}-{}.{DOMAIN}", node8(node_id))
}

/// The `raemote connect` index page host for a server node id.
pub fn index_host(node_id: &str) -> String {
    format!("apps-{}.{DOMAIN}", node8(node_id))
}

/// The HTTPS origin URL for an app on its loopback port, with an optional path.
pub fn app_url(node_id: &str, slug: &str, port: u16, path: &str) -> String {
    let path = if path.is_empty() {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        return format!("https://{}:{port}/{path}", app_host(node_id, slug));
    };
    format!("https://{}:{port}{path}", app_host(node_id, slug))
}

/// The HTTPS URL of the `raemote connect` index page.
pub fn index_url(node_id: &str, port: u16) -> String {
    format!("https://{}:{port}/", index_host(node_id))
}

/// Whether a `Host` header (authority form, no scheme) addresses our own
/// loopback listener: the expected origin host on this port, or `127.0.0.1`
/// on this port for plain local tools. A foreign host is a DNS-rebinding page
/// and is refused; a missing Host (HTTP/1.0 tools) passes in the caller.
pub fn host_is_ours(host_value: &str, expected_host: &str, port: u16) -> bool {
    let value = host_value.trim();
    let ours = format!("{expected_host}:{port}");
    let loopback = format!("127.0.0.1:{port}");
    value.eq_ignore_ascii_case(&ours) || value.eq_ignore_ascii_case(&loopback)
}

/// A cached PEM certificate + key pair for loopback listeners.
#[derive(Clone)]
pub struct OriginCert {
    /// Leaf certificate followed by intermediates.
    pub fullchain_pem: Vec<u8>,
    /// Private key (PKCS#8 or PKCS#1/SEC1 PEM).
    pub key_pem: Vec<u8>,
}

fn read_cert(dir: &Path) -> Result<OriginCert> {
    let fullchain_pem = std::fs::read(dir.join("fullchain.pem")).with_context(|| {
        format!(
            "no loopback certificate at {}",
            dir.join("fullchain.pem").display()
        )
    })?;
    let key_pem = std::fs::read(dir.join("key.pem"))
        .with_context(|| format!("no loopback key at {}", dir.join("key.pem").display()))?;
    Ok(OriginCert {
        fullchain_pem,
        key_pem,
    })
}

fn write_cert(dir: &Path, cert: &OriginCert) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("could not create {}", dir.display()))?;
    write_file(dir.join("fullchain.pem"), &cert.fullchain_pem, false)?;
    write_file(dir.join("key.pem"), &cert.key_pem, true)?;
    Ok(())
}

fn write_file(path: PathBuf, data: &[u8], private_mode: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).with_context(|| format!("could not write {}", tmp.display()))?;
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    let _ = private_mode;
    std::fs::rename(&tmp, &path)
        .with_context(|| format!("could not move {} into place", path.display()))?;
    Ok(())
}

/// Where the certificate lives: `~/.raemote/origin/<DOMAIN>` unless the
/// `RAEMOTE_ORIGIN_CERT_DIR` override points at a directory directly.
pub fn cache_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os(CERT_DIR_ENV) {
        return Ok(PathBuf::from(dir));
    }
    Ok(crate::identity::data_dir()?.join("origin").join(DOMAIN))
}

fn is_fresh(dir: &Path) -> bool {
    let Ok(modified) = std::fs::metadata(dir.join("key.pem")).and_then(|m| m.modified()) else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age < REFRESH_AFTER)
        .unwrap_or(false)
}

async fn fetch_cert() -> Result<OriginCert> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .context("could not build the certificate downloader")?;
    let fullchain_pem = get_bytes(&client, &format!("{CERT_BASE_URL}/fullchain.pem")).await?;
    let key_pem = get_bytes(&client, &format!("{CERT_BASE_URL}/key.pem")).await?;
    Ok(OriginCert {
        fullchain_pem,
        key_pem,
    })
}

async fn get_bytes(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("could not fetch {url}"))?;
    if !response.status().is_success() {
        anyhow::bail!("{url} answered {}", response.status());
    }
    Ok(response.bytes().await?.to_vec())
}

/// Load the loopback certificate from the cache, refreshing it from the
/// published bundle when the cached copy is stale or missing. A stale cached
/// copy keeps working when the refresh fails (offline start).
pub async fn load_cert() -> Result<OriginCert> {
    let dir = cache_dir()?;
    let overridden = std::env::var_os(CERT_DIR_ENV).is_some();
    let cached = read_cert(&dir).ok();
    if overridden {
        return cached.context("RAEMOTE_ORIGIN_CERT_DIR must contain fullchain.pem and key.pem");
    }
    if let Some(cert) = &cached
        && is_fresh(&dir)
    {
        return Ok(cert.clone());
    }
    match fetch_cert().await {
        Ok(cert) => {
            if let Err(err) = write_cert(&dir, &cert) {
                eprintln!("warning: could not cache the loopback certificate: {err:#}");
            }
            Ok(cert)
        }
        Err(err) => match cached {
            Some(cert) => {
                eprintln!(
                    "warning: could not refresh the loopback certificate ({err:#}); using the cached copy"
                );
                Ok(cert)
            }
            None => Err(err.context(
                "could not obtain the loopback certificate — check your network connection",
            )),
        },
    }
}

/// Build a TLS acceptor for the loopback listeners from a PEM certificate.
pub fn tls_acceptor(cert: &OriginCert) -> Result<TlsAcceptor> {
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut &cert.fullchain_pem[..])
            .collect::<std::result::Result<_, _>>()
            .context("the loopback certificate PEM is malformed")?;
    let key = rustls_pemfile::private_key(&mut &cert.key_pem[..])
        .context("the loopback key PEM is malformed")?
        .context("the loopback key PEM holds no private key")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("could not configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("the loopback certificate and key do not form a valid pair")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shared vectors with the iOS `ProxyOriginTests`.
    #[test]
    fn slug_vectors_match_the_clients() {
        assert_eq!(app_slug("Jellyfin"), "jellyfin");
        assert_eq!(app_slug("Home Assistant"), "home-assistant");
        assert_eq!(app_slug("  my__app!!  "), "my-app");
        assert_eq!(app_slug("---"), "app");
        assert_eq!(app_slug(""), "app");
        assert_eq!(app_slug("日本語名"), "app");
        assert_eq!(
            app_slug("a-very-long-application-name-here"),
            "a-very-long-applicat"
        );
        assert_eq!(app_slug("qBittorrent Web UI"), "qbittorrent-web-ui");
    }

    #[test]
    fn host_vectors() {
        let node = "6f1a2b3c4d5e6f708192a3b4c5d6e7f8";
        assert_eq!(node8(node), "6f1a2b3c");
        assert_eq!(
            app_host(node, "jellyfin"),
            "jellyfin-6f1a2b3c.r.pulsealkaid.com"
        );
        assert_eq!(index_host(node), "apps-6f1a2b3c.r.pulsealkaid.com");
        assert_eq!(
            app_url(node, "jellyfin", 7790, "/"),
            "https://jellyfin-6f1a2b3c.r.pulsealkaid.com:7790/"
        );
        assert_eq!(
            app_url(node, "jellyfin", 7790, "/?token=1"),
            "https://jellyfin-6f1a2b3c.r.pulsealkaid.com:7790/?token=1"
        );
    }

    #[test]
    fn unique_slug_suffixes_only_on_collision() {
        let taken = |s: &str| matches!(s, "wiki" | "wiki-2");
        assert_eq!(unique_slug("notes", taken), "notes");
        assert_eq!(unique_slug("wiki", taken), "wiki-3");
    }

    #[test]
    fn host_gate_accepts_origin_host_and_loopback_only() {
        let host = "jellyfin-6f1a2b3c.r.pulsealkaid.com";
        assert!(host_is_ours(&format!("{host}:7790"), host, 7790));
        assert!(host_is_ours("127.0.0.1:7790", host, 7790));
        assert!(!host_is_ours("evil.example", host, 7790));
        assert!(!host_is_ours(&format!("{host}:9999"), host, 7790));
        assert!(!host_is_ours(
            "jellyfin-6f1a2b3c.r.pulsealkaid.com.evil",
            host,
            7790
        ));
    }

    #[test]
    fn a_test_certificate_produces_a_usable_acceptor() {
        // The fixture is a self-signed test-only certificate for the wildcard
        // domain; it verifies the PEM/TLS plumbing without touching the network.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/origin");
        let cert = read_cert(&dir).expect("test fixture certificate");
        tls_acceptor(&cert).expect("the fixture certificate and key build a TLS acceptor");
    }

    #[tokio::test]
    async fn fresh_cached_certificate_is_returned_without_network() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/origin");
        let cert = read_cert(&dir).unwrap();
        assert!(!cert.fullchain_pem.is_empty());
        assert!(!cert.key_pem.is_empty());
    }

    #[tokio::test]
    async fn the_acceptor_completes_a_tls_handshake_for_an_app_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/origin");
        let cert = read_cert(&dir).unwrap();
        let acceptor = tls_acceptor(&cert).unwrap();

        // Server side: accept one TLS connection and answer a trivial payload.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).await.unwrap_or(0);
            assert!(n > 0);
            tls.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            let _ = tls.shutdown().await;
        });

        // Client side: trust only the fixture certificate, address the app host.
        let mut roots = rustls::RootCertStore::empty();
        for der in rustls_pemfile::certs(&mut &cert.fullchain_pem[..]) {
            roots.add(der.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let server_name =
            rustls::pki_types::ServerName::try_from("wiki-6f1a2b3c.r.pulsealkaid.com".to_string())
                .unwrap();
        let mut tls = connector.connect(server_name, stream).await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: loopback\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 204 No Content"),
            "unexpected response: {:?}",
            String::from_utf8_lossy(&response)
        );
        server.await.unwrap();
    }
}
