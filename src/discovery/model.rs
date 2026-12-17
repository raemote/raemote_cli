//! Data types shared by the discovery pipeline.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Transport scheme used to reach a catalog app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    /// Plain HTTP.
    Http,
    /// HTTPS, including locally self-signed reverse proxies when configured.
    Https,
}

impl Scheme {
    /// Lowercase scheme string for URLs.
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// Where a catalog app lives. `host` is stored without brackets
/// (e.g. `127.0.0.1`, `::1`) so origins dedupe consistently.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    /// Transport scheme.
    pub scheme: Scheme,
    /// Logical host (the HTTP `Host` header and TLS server name), without
    /// brackets. For a reverse-proxy vhost this is the virtual hostname while
    /// the TCP connection still goes to loopback.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Whether TLS certificate verification is skipped (loopback/local
    /// reverse proxies with self-signed certificates). Never used for plain
    /// HTTP.
    pub insecure: bool,
}

impl Origin {
    /// An HTTP origin.
    pub fn http(host: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: Scheme::Http,
            host: host.into(),
            port,
            insecure: false,
        }
    }

    /// An HTTPS origin.
    pub fn https(host: impl Into<String>, port: u16, insecure: bool) -> Self {
        Self {
            scheme: Scheme::Https,
            host: host.into(),
            port,
            insecure,
        }
    }

    /// The host to open the TCP connection to. Raemote only reaches apps on
    /// the server itself: IP literals are dialed directly (a LAN bind is kept),
    /// while hostname origins are virtual hosts routed to loopback.
    pub fn connect_host(&self) -> &str {
        if self.host.parse::<std::net::IpAddr>().is_ok() {
            &self.host
        } else {
            "127.0.0.1"
        }
    }

    /// Parse an `http://` or `https://` base URL for `raemote expose`.
    ///
    /// Only an origin (no path, query, fragment, or credentials) is accepted.
    /// The host is preserved as the virtual host / TLS server name; the TCP
    /// connection always goes to the local machine.
    pub fn parse_url(raw: &str, insecure: bool) -> anyhow::Result<Self> {
        let raw = raw.trim();
        let url = url::Url::parse(raw).map_err(|e| anyhow::anyhow!("invalid URL '{raw}': {e}"))?;
        let scheme = match url.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            other => anyhow::bail!("unsupported scheme '{other}' (use http:// or https://)"),
        };
        if !url.username().is_empty() || url.password().is_some() {
            anyhow::bail!("URL must not contain credentials");
        }
        if url.path() != "/" && !url.path().is_empty() {
            anyhow::bail!("URL must be an origin without a path");
        }
        if url.query().is_some() || url.fragment().is_some() {
            anyhow::bail!("URL must not contain a query or fragment");
        }
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("URL has no host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        if host.is_empty() || matches!(host.as_str(), "0.0.0.0" | "::") {
            anyhow::bail!("URL host must name a local or virtual host");
        }
        let port = url.port_or_known_default().unwrap_or(match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        });
        if port == 0 {
            anyhow::bail!("URL port must not be 0");
        }
        Ok(Self {
            scheme,
            host,
            port,
            insecure: matches!(scheme, Scheme::Https) && insecure,
        })
    }

    /// `host:port`, bracketing IPv6 literals for use in URLs.
    ///
    /// ```
    /// use raemote::discovery::model::Origin;
    ///
    /// assert_eq!(Origin::http("127.0.0.1", 3000).authority(), "127.0.0.1:3000");
    /// assert_eq!(Origin::http("::1", 3000).authority(), "[::1]:3000");
    /// ```
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Normalize a bound socket address into a locally reachable host string.
    ///
    /// Wildcard binds (`0.0.0.0` / `::`) map to IPv4 loopback; everything else
    /// (including a specific LAN IP the process chose to bind) is kept as-is.
    pub fn local_host(addr: SocketAddr) -> String {
        let ip = addr.ip();
        if ip.is_unspecified() {
            "127.0.0.1".to_string()
        } else {
            ip.to_string()
        }
    }

    /// Parse a `host:port` authority into an HTTP origin.
    ///
    /// IPv6 literals may be bracketed; `localhost` and wildcard hosts are
    /// normalized to `127.0.0.1` so they match how discovery reports origins.
    ///
    /// ```
    /// use raemote::discovery::model::Origin;
    ///
    /// assert_eq!(
    ///     Origin::parse_authority("127.0.0.1:10808").unwrap(),
    ///     Origin::http("127.0.0.1", 10808)
    /// );
    /// assert_eq!(Origin::parse_authority("localhost:3000").unwrap(), Origin::http("127.0.0.1", 3000));
    /// assert_eq!(Origin::parse_authority("[::1]:8080").unwrap(), Origin::http("::1", 8080));
    /// assert!(Origin::parse_authority("nope").is_none());
    /// ```
    pub fn parse_authority(s: &str) -> Option<Self> {
        let s = s.trim();
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            let (host, rest) = rest.split_once(']')?;
            (
                host.to_string(),
                rest.strip_prefix(':')?.parse::<u16>().ok()?,
            )
        } else {
            let (host, port) = s.rsplit_once(':')?;
            (host.to_string(), port.parse::<u16>().ok()?)
        };
        if port == 0 || host.is_empty() {
            return None;
        }
        let host = match host.as_str() {
            "localhost" | "0.0.0.0" | "::" => "127.0.0.1".to_string(),
            other => other.to_string(),
        };
        Some(Origin::http(host, port))
    }
}

/// A locally discovered web app, before catalog naming/merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredApp {
    /// Where the app is reachable.
    pub origin: Origin,
    /// Page title, when the probe found one.
    pub title: Option<String>,
    /// Same-origin path of the page's declared icon, when one was found.
    pub icon: Option<String>,
    /// Owning process name, when known.
    pub process: Option<String>,
    /// Owning process id, when known.
    pub pid: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_brackets_ipv6() {
        assert_eq!(
            Origin::http("127.0.0.1", 3000).authority(),
            "127.0.0.1:3000"
        );
        assert_eq!(Origin::http("::1", 3000).authority(), "[::1]:3000");
    }

    #[test]
    fn local_host_normalizes_wildcard() {
        let v4: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert_eq!(Origin::local_host(v4), "127.0.0.1");
        let v6: SocketAddr = "[::]:8080".parse().unwrap();
        assert_eq!(Origin::local_host(v6), "127.0.0.1");
        let lo: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(Origin::local_host(lo), "127.0.0.1");
        let lo6: SocketAddr = "[::1]:8080".parse().unwrap();
        assert_eq!(Origin::local_host(lo6), "::1");
        let lan: SocketAddr = "192.168.1.5:8080".parse().unwrap();
        assert_eq!(Origin::local_host(lan), "192.168.1.5");
    }

    #[test]
    fn parse_url_preserves_vhost_and_rejects_paths() {
        let https = Origin::parse_url("https://Wiki.Lan:8443/", true).unwrap();
        assert_eq!(https.scheme, Scheme::Https);
        assert_eq!(https.host, "wiki.lan");
        assert_eq!(https.port, 8443);
        assert!(https.insecure);
        assert_eq!(https.connect_host(), "127.0.0.1");
        assert_eq!(https.authority(), "wiki.lan:8443");

        let http = Origin::parse_url("http://127.0.0.1:3000", true).unwrap();
        assert!(!http.insecure, "insecure only applies to HTTPS");
        assert_eq!(http.connect_host(), "127.0.0.1");
        assert!(Origin::parse_url("https://example.test/path", false).is_err());
        assert!(Origin::parse_url("ftp://example.test", false).is_err());
        assert!(Origin::parse_url("https://user:pass@example.test", false).is_err());
    }

    #[test]
    fn parse_authority_normalizes_and_rejects() {
        assert_eq!(
            Origin::parse_authority("127.0.0.1:10808").unwrap(),
            Origin::http("127.0.0.1", 10808)
        );
        assert_eq!(
            Origin::parse_authority(" localhost:3000 ").unwrap(),
            Origin::http("127.0.0.1", 3000)
        );
        assert_eq!(
            Origin::parse_authority("[::1]:8080").unwrap(),
            Origin::http("::1", 8080)
        );
        assert_eq!(
            Origin::parse_authority("0.0.0.0:5000").unwrap(),
            Origin::http("127.0.0.1", 5000)
        );
        // Missing host/port, zero port, and non-numeric port are all rejected.
        assert!(Origin::parse_authority("127.0.0.1").is_none());
        assert!(Origin::parse_authority("127.0.0.1:0").is_none());
        assert!(Origin::parse_authority(":8080").is_none());
        assert!(Origin::parse_authority("host:abc").is_none());
    }
}
