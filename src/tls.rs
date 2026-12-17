//! Outgoing TLS for upstream apps: local HTTPS probes and the reverse proxy.
//!
//! Two client configurations exist: one verifies against the OS trust store
//! (the default for `raemote expose https://…` and public certificates), and
//! one skips certificate verification for loopback/private reverse proxies
//! (`--insecure`, and discovered HTTPS listeners). Connections always dial
//! loopback for hostname origins so vhosts work without DNS changes.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use hyper::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tower_service::Service;

use crate::discovery::model::{Origin, Scheme};

/// A client TLS configuration; built once per mode because loading native
/// roots is relatively expensive.
pub fn client_config(insecure: bool) -> Arc<ClientConfig> {
    static VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static INSECURE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if insecure {
        INSECURE
            .get_or_init(|| Arc::new(build_config(true)))
            .clone()
    } else {
        VERIFIED
            .get_or_init(|| Arc::new(build_config(false)))
            .clone()
    }
}

fn build_config(insecure: bool) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring provider supports the default protocol versions");
    let mut config = if insecure {
        versions
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new()))
            .with_no_client_auth()
    } else {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let mut added = 0usize;
        for cert in loaded.certs {
            if roots.add(cert).is_ok() {
                added += 1;
            }
        }
        if added == 0 {
            tracing::warn!(
                errors = loaded.errors.len(),
                "no system root certificates loaded; HTTPS verification will fail"
            );
        }
        versions.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

#[derive(Debug)]
struct NoCertificateVerification {
    algorithms: WebPkiSupportedAlgorithms,
}

impl NoCertificateVerification {
    fn new() -> Self {
        Self {
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Plain TCP or TLS connection to an upstream origin.
pub enum LocalStream {
    /// Plain HTTP connection.
    Plain(TcpStream),
    /// HTTPS connection.
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for LocalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LocalStream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            LocalStream::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            LocalStream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            LocalStream::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LocalStream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            LocalStream::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LocalStream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            LocalStream::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl Connection for LocalStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

/// Open a connection to `origin`: TCP to its connect host, then TLS when the
/// origin uses HTTPS. The TLS server name is the origin's logical host, so
/// reverse-proxy vhosts verify (or handshake) under their hostname.
pub async fn connect(origin: &Origin) -> io::Result<LocalStream> {
    let tcp = connect_tcp(origin.connect_host(), origin.port).await?;
    maybe_tls(origin, tcp).await
}

async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let addr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => SocketAddr::from(([127, 0, 0, 1], port)),
    };
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn maybe_tls(origin: &Origin, tcp: TcpStream) -> io::Result<LocalStream> {
    if origin.scheme == Scheme::Http {
        return Ok(LocalStream::Plain(tcp));
    }
    let server_name = ServerName::try_from(origin.host.clone()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS server name '{}'", origin.host),
        )
    })?;
    let connector = TlsConnector::from(client_config(origin.insecure));
    let tls = connector.connect(server_name, tcp).await?;
    Ok(LocalStream::Tls(Box::new(tls)))
}

/// Connector for hyper's legacy client that dials loopback for hostname
/// origins and speaks HTTPS according to `insecure`.
#[derive(Clone)]
pub struct LocalConnector {
    config: Arc<ClientConfig>,
    insecure: bool,
}

impl LocalConnector {
    /// Build a connector using verified (`insecure = false`) or permissive TLS.
    pub fn new(insecure: bool) -> Self {
        Self {
            config: client_config(insecure),
            insecure,
        }
    }
}

impl Service<Uri> for LocalConnector {
    type Response = TokioIo<LocalStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let config = self.config.clone();
        let insecure = self.insecure;
        Box::pin(async move {
            let scheme = uri.scheme_str().unwrap_or("http");
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URI has no host"))?
                .trim_matches(|c| c == '[' || c == ']')
                .to_string();
            let port = uri.port_u16().unwrap_or(match scheme {
                "https" => 443,
                _ => 80,
            });
            let tcp = connect_tcp(&host, port).await?;
            if scheme != "https" {
                return Ok(TokioIo::new(LocalStream::Plain(tcp)));
            }
            let server_name = ServerName::try_from(host).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
            })?;
            let connector = TlsConnector::from(config);
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                if insecure {
                    io::Error::other(err)
                } else {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS verification failed (use --insecure for a local certificate): {err}"),
                    )
                }
            })?;
            Ok(TokioIo::new(LocalStream::Tls(Box::new(tls))))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;

    #[tokio::test]
    async fn connector_connects_to_loopback_with_host_and_insecure_tls() {
        use std::fs::File;
        use std::io::BufReader;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/origin");
        let certs = rustls_pemfile::certs(&mut BufReader::new(
            File::open(format!("{dir}/fullchain.pem")).unwrap(),
        ))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
        let key = rustls_pemfile::private_key(&mut BufReader::new(
            File::open(format!("{dir}/key.pem")).unwrap(),
        ))
        .unwrap()
        .unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tls.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = tx.send(req);
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let client: Client<LocalConnector, String> =
            Client::builder(TokioExecutor::new()).build(LocalConnector::new(true));
        let uri = format!("https://wiki-6f1a2b3c.r.pulsealkaid.com:{port}/app/wiki/hello?x=1")
            .parse()
            .unwrap();
        use http_body_util::BodyExt;
        let response = client.get(uri).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
        let req = rx.await.unwrap();
        assert!(
            req.starts_with("GET /app/wiki/hello?x=1 HTTP/1.1"),
            "request line was {req:?}"
        );
        assert!(
            req.contains("host: wiki-6f1a2b3c.r.pulsealkaid.com"),
            "virtual host header was {req:?}"
        );
    }
}
