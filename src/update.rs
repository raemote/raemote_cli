//! Release update checks and the `raemote update` installer wrapper.
//!
//! The check is deliberately cheap: it only reaches the network once per
//! [`CHECK_INTERVAL_SECS`] (or once per [`RETRY_AFTER_FAILURE_SECS`] after a
//! failure) and caches the answer in `~/.raemote/update-check.json`. Every
//! other CLI invocation only reads that small file.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// How often the automatic release check runs.
pub const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// How long to wait before retrying a failed release check.
pub const RETRY_AFTER_FAILURE_SECS: u64 = 60 * 60;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);

const GITEE_RELEASE_API: &str = "https://gitee.com/api/v5/repos/pppkin/raemote_cli/releases/latest";
const GITHUB_RELEASE_API: &str = "https://api.github.com/repos/raemote/raemote_cli/releases/latest";
const GITEE_INSTALL_SCRIPT: &str = "https://gitee.com/pppkin/raemote_cli/raw/main/install.sh";
const GITHUB_INSTALL_SCRIPT: &str = "https://github.com/raemote/raemote_cli/raw/main/install.sh";

/// The version of the binary that is currently running.
pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Parse a release tag or version into `(major, minor, patch)`.
///
/// A leading `v`, a pre-release suffix (`-rc1`), and a build suffix (`+…`) are
/// accepted and ignored. Anything that does not start with three numeric
/// components is rejected.
pub fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let trimmed = version.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Whether `latest` is a newer release than `current`.
///
/// Unparseable versions are treated as not newer, so a malformed release tag
/// can never produce an update prompt.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

/// A release check result, suitable for `raemote update --check --json`.
#[derive(Debug, Clone, Serialize)]
pub struct ReleaseCheck {
    /// The installed CLI version.
    pub current: String,
    /// The latest published release version.
    pub latest: String,
    /// Which source answered (`gitee`, `github`, or a test override).
    pub source: String,
    /// Whether `latest` is newer than `current`.
    pub update_available: bool,
}

/// Check the latest release without changing the cached daily result.
pub async fn check_for_update(source: &str) -> Result<ReleaseCheck> {
    let (latest, source) = fetch_latest_version(source).await?;
    let current = current_version().to_string();
    let update_available = is_newer(&latest, &current);
    Ok(ReleaseCheck {
        current,
        latest,
        source: source.to_string(),
        update_available,
    })
}

/// Fetch the latest release version from the selected source.
///
/// `RAEMOTE_UPDATE_CHECK_URL` overrides the release API with a single URL (a
/// `file://` URL works) so the check can be tested without network access.
pub async fn fetch_latest_version(source: &str) -> Result<(String, &'static str)> {
    if let Ok(url) = std::env::var("RAEMOTE_UPDATE_CHECK_URL") {
        let body = http_get(&url, REQUEST_TIMEOUT)
            .await
            .with_context(|| format!("could not fetch {url}"))?;
        let version = parse_release_json(&body)
            .with_context(|| format!("{url} did not contain a release tag"))?;
        return Ok((version, "override"));
    }

    match source {
        "gitee" | "github" => {
            let (url, name) = if source == "gitee" {
                (GITEE_RELEASE_API, "gitee")
            } else {
                (GITHUB_RELEASE_API, "github")
            };
            if let Some(body) = http_get(url, REQUEST_TIMEOUT).await
                && let Some(version) = parse_release_json(&body)
            {
                return Ok((version, name));
            }
        }
        "auto" => {
            // Gitee is a mirror and can lag behind GitHub when its sync job
            // fails, so compare both answers instead of trusting the first one.
            let mut candidates = Vec::new();
            for (url, name) in [(GITEE_RELEASE_API, "gitee"), (GITHUB_RELEASE_API, "github")] {
                if let Some(body) = http_get(url, REQUEST_TIMEOUT).await
                    && let Some(version) = parse_release_json(&body)
                {
                    candidates.push((version, name));
                }
            }
            if let Some(found) = newest_release(candidates) {
                return Ok(found);
            }
        }
        other => anyhow::bail!("invalid update source '{other}' (expected auto|gitee|github)"),
    }
    anyhow::bail!("could not reach the Gitee or GitHub release API")
}

/// Choose the highest parseable release from the sources that answered.
/// Ties keep the earlier source (Gitee, the faster mirror, is listed first).
fn newest_release(candidates: Vec<(String, &'static str)>) -> Option<(String, &'static str)> {
    let mut best: Option<((u64, u64, u64), String, &'static str)> = None;
    for (version, source) in candidates {
        let Some(parsed) = parse_version(&version) else {
            continue;
        };
        if let Some((current, _, _)) = &best
            && parsed <= *current
        {
            continue;
        }
        best = Some((parsed, version, source));
    }
    best.map(|(_, version, source)| (version, source))
}

/// Extract `tag_name` from a release API response.
fn parse_release_json(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let tag = value.get("tag_name")?.as_str()?.trim();
    if tag.is_empty() {
        return None;
    }
    Some(tag.trim_start_matches('v').to_string())
}

/// The cached result of the last automatic check.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCheckCache {
    /// Unix time of the last network check (success or failure).
    #[serde(default)]
    pub checked_at_unix: Option<u64>,
    /// The latest known release version.
    #[serde(default)]
    pub latest_version: Option<String>,
    /// The version for which the user has already been notified.
    #[serde(default)]
    pub notified_version: Option<String>,
}

/// Path of the update-check cache.
pub fn cache_path() -> Result<PathBuf> {
    Ok(crate::identity::data_dir()?.join("update-check.json"))
}

/// Load the cache; a missing or corrupt file is simply an empty cache.
pub fn load_cache(path: &Path) -> UpdateCheckCache {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Save the cache atomically with private permissions.
pub fn save_cache(path: &Path, cache: &UpdateCheckCache) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        crate::identity::restrict(parent, 0o700);
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(cache)?)
        .with_context(|| format!("failed to write {}", tmp.display()))?;
    crate::identity::restrict(&tmp, 0o600);
    std::fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

/// Whether the daily check is due.
pub fn is_due(cache: &UpdateCheckCache, now_unix: u64) -> bool {
    cache
        .checked_at_unix
        .is_none_or(|checked| now_unix.saturating_sub(checked) >= CHECK_INTERVAL_SECS)
}

/// Record a successful check. A fresh check clears the notification marker so
/// a still-unapplied update is mentioned again the next day.
pub fn record_success(cache: &mut UpdateCheckCache, latest: &str, now_unix: u64) {
    cache.checked_at_unix = Some(now_unix);
    cache.latest_version = Some(latest.to_string());
    cache.notified_version = None;
}

/// Record a failed check, retrying after [`RETRY_AFTER_FAILURE_SECS`].
pub fn record_failure(cache: &mut UpdateCheckCache, now_unix: u64) {
    cache.checked_at_unix =
        Some(now_unix.saturating_sub(CHECK_INTERVAL_SECS - RETRY_AFTER_FAILURE_SECS));
}

/// Remember that this version has been shown to the user.
pub fn mark_notified(cache: &mut UpdateCheckCache, latest: &str) {
    cache.notified_version = Some(latest.to_string());
}

/// A private temporary directory for the downloaded installer.
pub struct UpdateTempDir {
    path: PathBuf,
}

impl UpdateTempDir {
    /// Create a fresh private directory under the system temporary directory.
    pub fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "raemote-update-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        crate::identity::restrict(&path, 0o700);
        Ok(Self { path })
    }

    /// The directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UpdateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Download the official installer script for `source` into `dest`.
///
/// Returns the URL that was used. `RAEMOTE_INSTALL_SCRIPT_URL` overrides the
/// source for tests and local installs.
pub async fn download_install_script(source: &str, dest: &Path) -> Result<String> {
    if let Ok(url) = std::env::var("RAEMOTE_INSTALL_SCRIPT_URL") {
        download_to(&url, dest, SCRIPT_TIMEOUT)
            .await
            .with_context(|| format!("could not download {url}"))?;
        if !looks_like_installer(dest) {
            anyhow::bail!("{url} did not return the raemote installer");
        }
        return Ok(url);
    }

    let mut errors = Vec::new();
    for url in install_script_urls(source)? {
        match download_to(url, dest, SCRIPT_TIMEOUT).await {
            Ok(()) if looks_like_installer(dest) => return Ok(url.to_string()),
            Ok(()) => errors.push(format!("{url}: response was not the raemote installer")),
            Err(err) => errors.push(format!("{url}: {err}")),
        }
    }
    anyhow::bail!(
        "could not download the installer:\n  {}",
        errors.join("\n  ")
    )
}

fn install_script_urls(source: &str) -> Result<&'static [&'static str]> {
    match source {
        "gitee" => Ok(&[GITEE_INSTALL_SCRIPT]),
        "github" => Ok(&[GITHUB_INSTALL_SCRIPT]),
        "auto" => Ok(&[GITEE_INSTALL_SCRIPT, GITHUB_INSTALL_SCRIPT]),
        other => anyhow::bail!("invalid update source '{other}' (expected auto|gitee|github)"),
    }
}

fn looks_like_installer(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .map(|text| text.starts_with("#!/bin/sh") && text.contains("raemote installer"))
        .unwrap_or(false)
}

/// Run the downloaded installer against the directory holding this CLI.
///
/// The installer owns the actual upgrade (checksum verification, staging,
/// deferred restart, and rollback); this only supplies the flags and keeps
/// its output on the user's terminal.
pub async fn run_installer(
    script: &Path,
    bin_dir: &Path,
    source: &str,
    tag: Option<&str>,
    restart_now: bool,
    json: bool,
) -> Result<()> {
    let mut command = tokio::process::Command::new("sh");
    command.arg(script);
    command.arg("--bin-dir").arg(bin_dir);
    command.arg("--source").arg(source);
    if let Some(tag) = tag {
        command.arg("--tag").arg(tag);
    }
    if restart_now {
        command.arg("--restart-now");
    }
    if json {
        command.arg("--json");
    }
    command.env("RAEMOTE_NO_UPDATE_CHECK", "1");
    // `raemote update` is managed: the installer must not stop for the
    // interactive "reload your shell" question. The caller already chose the
    // directory explicitly (or confirmed it above).
    command.env("RAEMOTE_NO_PROMPT", "1");

    let status = command.status().await.context("could not start `sh`")?;
    if !status.success() {
        anyhow::bail!("the installer exited with {status}");
    }
    Ok(())
}

/// Fetch `url` as text using curl, falling back to wget only when curl is not
/// installed.
async fn http_get(url: &str, timeout: Duration) -> Option<String> {
    let seconds = timeout.as_secs().max(1).to_string();
    match tokio::process::Command::new("curl")
        .args(["-fsSL", "--max-time", &seconds, url])
        .output()
        .await
    {
        Ok(output) if output.status.success() => {
            return Some(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        Ok(_) => return None,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }

    let output = tokio::process::Command::new("wget")
        .args(["-q", "-T", &seconds, "-O", "-", url])
        .output()
        .await
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Download `url` to `dest`, using curl or wget.
async fn download_to(url: &str, dest: &Path, timeout: Duration) -> Result<()> {
    let seconds = timeout.as_secs().max(1).to_string();
    let dest_arg = dest.to_string_lossy().into_owned();
    match tokio::process::Command::new("curl")
        .args(["-fsSL", "--max-time", &seconds, "-o", &dest_arg, url])
        .output()
        .await
    {
        Ok(output) if output.status.success() => return Ok(()),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("curl failed: {}", stderr.trim());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("failed to run curl"),
    }

    let output = tokio::process::Command::new("wget")
        .args(["-q", "-T", &seconds, "-O", &dest_arg, url])
        .output()
        .await
        .context("need 'curl' or 'wget' to download updates")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("wget failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_v_prefixed_versions() {
        assert_eq!(parse_version("0.4.1"), Some((0, 4, 1)));
        assert_eq!(parse_version("v0.5.0"), Some((0, 5, 0)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("1.2.3-rc1"), Some((1, 2, 3)));
        assert_eq!(parse_version("1.2.3+build"), Some((1, 2, 3)));
        assert_eq!(parse_version("garbage"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }

    #[test]
    fn compares_versions_numerically_not_lexically() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("v0.5.0", "0.4.1"));
        assert!(!is_newer("0.4.1", "0.4.1"));
        assert!(!is_newer("0.5.0-rc1", "0.5.0"));
        assert!(!is_newer("not-a-version", "0.4.1"));
    }

    #[test]
    fn auto_source_prefers_the_newest_answer() {
        let picked = newest_release(vec![
            ("0.4.2".to_string(), "gitee"),
            ("0.5.0".to_string(), "github"),
        ])
        .unwrap();
        assert_eq!(picked, ("0.5.0".to_string(), "github"));
        let tie = newest_release(vec![
            ("0.5.0".to_string(), "gitee"),
            ("v0.5.0".to_string(), "github"),
        ])
        .unwrap();
        assert_eq!(tie, ("0.5.0".to_string(), "gitee"));
        assert_eq!(newest_release(vec![("garbage".to_string(), "gitee")]), None);
    }

    #[test]
    fn parses_the_release_tag_json() {
        assert_eq!(
            parse_release_json(r#"{"tag_name":"v0.5.0"}"#),
            Some("0.5.0".to_string())
        );
        assert_eq!(parse_release_json(r#"{"message":"rate limited"}"#), None);
        assert_eq!(parse_release_json("not json"), None);
    }

    #[test]
    fn the_daily_check_is_due_once_per_day() {
        let now = 1_700_000_000;
        let mut cache = UpdateCheckCache::default();
        assert!(is_due(&cache, now));

        record_success(&mut cache, "0.5.0", now);
        assert!(!is_due(&cache, now + CHECK_INTERVAL_SECS - 1));
        assert!(is_due(&cache, now + CHECK_INTERVAL_SECS));
        assert_eq!(cache.latest_version.as_deref(), Some("0.5.0"));
        assert_eq!(cache.notified_version, None);
    }

    #[test]
    fn a_failed_check_retries_after_an_hour() {
        let now = 1_700_000_000;
        let mut cache = UpdateCheckCache::default();
        record_failure(&mut cache, now);
        assert!(!is_due(&cache, now + RETRY_AFTER_FAILURE_SECS - 1));
        assert!(is_due(&cache, now + RETRY_AFTER_FAILURE_SECS));
    }

    #[test]
    fn notification_is_remembered_until_the_next_daily_check() {
        let mut cache = UpdateCheckCache::default();
        record_success(&mut cache, "0.5.0", 100);
        mark_notified(&mut cache, "0.5.0");
        assert_eq!(cache.notified_version.as_deref(), Some("0.5.0"));
        record_success(&mut cache, "0.5.0", 200);
        assert_eq!(cache.notified_version, None);
    }

    #[test]
    fn cache_roundtrips_through_a_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        let mut cache = UpdateCheckCache::default();
        record_success(&mut cache, "0.5.0", 123);
        save_cache(&path, &cache).unwrap();
        let loaded = load_cache(&path);
        assert_eq!(loaded.checked_at_unix, Some(123));
        assert_eq!(loaded.latest_version.as_deref(), Some("0.5.0"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
