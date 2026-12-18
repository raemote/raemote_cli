//! Built-in server alerts pushed to paired phones.
//!
//! The daemon checks disk space, configured deadlines and available updates on
//! a timer. Every alert is a normal encrypted push to all authorized,
//! registered devices; delivery is at most once per crossing/day and the
//! small state file records what has already been announced.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::auth::AuthState;
use crate::config::{Config, DeadlineConfig};
use crate::push::envelope::NotifyTarget;
use crate::push::{NotifyAllRequest, PushService};

/// How often the daemon runs the built-in alert checks.
pub const ALERT_CHECK_INTERVAL_SECS: u64 = 900;
/// How long the daemon waits after startup before the first check.
pub const ALERT_FIRST_CHECK_DELAY_SECS: u64 = 30;
const DISK_HYSTERESIS: u8 = 5;
const DISK_COOLDOWN_SECS: u64 = 24 * 60 * 60;
const UPDATE_CHECK_SECS: u64 = 24 * 60 * 60;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// Alert progress persisted between daemon restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    /// Whether the disk was last seen above the threshold.
    pub disk_high: bool,
    /// When the disk alert was last delivered.
    pub disk_last_notified_unix: Option<u64>,
    /// Latest version last announced, if any.
    pub update_notified_version: Option<String>,
    /// Latest version last fetched from the update source.
    pub update_latest_version: Option<String>,
    /// When the update source was last queried.
    pub last_update_check_unix: Option<u64>,
    /// Deadline key (`name|date`) → last announced stage.
    pub deadline_stages: BTreeMap<String, String>,
}

/// A deadline alert that should be sent now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadlineNotification {
    /// Stable key (`name|date`) and announced stage.
    pub key: String,
    /// Stage: `7d`, `due`, or `overdue`.
    pub stage: String,
    /// Push title.
    pub title: String,
    /// Push body.
    pub content: String,
}

/// Result of evaluating the disk threshold for one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskDecision {
    /// Nothing to do.
    None,
    /// Disk is back under the hysteresis band; clear the high state.
    Reset,
    /// Send a disk-space alert.
    Notify,
}

/// Parse a `YYYY-MM-DD` date and return days since 1970-01-01 (UTC).
pub fn parse_date(value: &str) -> Result<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        bail!("date must be YYYY-MM-DD");
    }
    if !bytes[..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..].iter().all(u8::is_ascii_digit)
    {
        bail!("date must be YYYY-MM-DD");
    }
    let year: i64 = value[0..4].parse()?;
    let month: u32 = value[5..7].parse()?;
    let day: u32 = value[8..10].parse()?;
    if !(1970..=9999).contains(&year) {
        bail!("year must be between 1970 and 9999");
    }
    if !(1..=12).contains(&month) {
        bail!("month must be between 1 and 12");
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        bail!("day must be between 1 and {max_day} for that month");
    }
    Ok(days_from_civil(year, month, day))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Civil date → days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp: i64 = if month > 2 {
        (month - 3) as i64
    } else {
        (month + 9) as i64
    };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The UTC day number for a unix timestamp.
pub fn day_number(unix_secs: u64) -> i64 {
    (unix_secs / SECONDS_PER_DAY) as i64
}

/// Deadlines whose next stage should be announced today.
pub fn due_deadline_alerts(
    deadlines: &[DeadlineConfig],
    today: i64,
    state: &AlertState,
) -> Vec<DeadlineNotification> {
    let mut alerts = Vec::new();
    for deadline in deadlines {
        let Ok(due) = parse_date(&deadline.date) else {
            continue;
        };
        let days = due - today;
        let (stage, title, content) = if days > 7 {
            continue;
        } else if days > 0 {
            (
                "7d",
                format!("{} is due in {days} days", deadline.name),
                format!("Deadline: {}.", deadline.date),
            )
        } else if days == 0 {
            (
                "due",
                format!("{} is due today", deadline.name),
                format!("Deadline: {}.", deadline.date),
            )
        } else {
            (
                "overdue",
                format!("{} is overdue", deadline.name),
                format!("Deadline {} has passed.", deadline.date),
            )
        };
        let key = format!("{}|{}", deadline.name.trim(), deadline.date);
        if state.deadline_stages.get(&key).map(String::as_str) == Some(stage) {
            continue;
        }
        alerts.push(DeadlineNotification {
            key,
            stage: stage.to_string(),
            title,
            content,
        });
    }
    alerts
}

/// Evaluate the disk alert state for one check.
pub fn evaluate_disk(
    state: &AlertState,
    now_unix: u64,
    used_percent: u8,
    threshold: u8,
) -> DiskDecision {
    if used_percent >= threshold {
        let due = !state.disk_high
            || state
                .disk_last_notified_unix
                .map(|last| now_unix.saturating_sub(last) >= DISK_COOLDOWN_SECS)
                .unwrap_or(true);
        if due {
            DiskDecision::Notify
        } else {
            DiskDecision::None
        }
    } else if used_percent.saturating_add(DISK_HYSTERESIS) < threshold {
        if state.disk_high {
            DiskDecision::Reset
        } else {
            DiskDecision::None
        }
    } else {
        DiskDecision::None
    }
}

/// Used percentage and free bytes for `path`.
#[cfg(unix)]
pub fn disk_usage(path: &Path) -> Result<(u8, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // `statvfs` needs an existing path; fall back to its parent for a missing
    // mount point so a configured path that hasn't been created yet still
    // reports the filesystem it will live on.
    let mut probe = path.to_path_buf();
    if std::fs::metadata(&probe).is_err() {
        while let Some(parent) = probe.parent().map(Path::to_path_buf) {
            if std::fs::metadata(&parent).is_ok() {
                probe = parent;
                break;
            }
            if parent.as_os_str().is_empty() {
                break;
            }
            probe = parent;
        }
    }
    if std::fs::metadata(&probe).is_err() {
        probe = PathBuf::from("/");
    }
    let c_path = CString::new(probe.as_os_str().as_bytes())
        .with_context(|| format!("invalid disk path {}", probe.display()))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is writable.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statvfs {}", probe.display()));
    }
    let blocks = stat.f_blocks as u128;
    let avail = stat.f_bavail as u128;
    let free_bytes = avail.saturating_mul(stat.f_frsize as u128);
    if blocks == 0 {
        return Ok((0, free_bytes.min(u64::MAX as u128) as u64));
    }
    let used = blocks.saturating_sub(avail).saturating_mul(100) / blocks;
    Ok((used.min(100) as u8, free_bytes.min(u64::MAX as u128) as u64))
}

/// Human-readable byte count (base 1024).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Path of the default alert state file.
pub fn default_state_path() -> Result<PathBuf> {
    Ok(crate::identity::data_dir()?.join("alerts-state.json"))
}

/// Load persisted alert state; a missing file is the default state.
pub fn load_state(path: &Path) -> Result<AlertState> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let state: AlertState = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", path.display()))?;
            Ok(state)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(AlertState::default()),
        Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
    }
}

/// Persist alert state atomically with mode `0600`.
pub fn save_state(path: &Path, state: &AlertState) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        crate::identity::restrict(parent, 0o700);
    }
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(state)?;
    std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    crate::identity::restrict(&tmp, 0o600);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Run the alert loop until shutdown. Configuration is re-read each pass, so
/// deadlines and thresholds hot-reload.
pub async fn run_until_shutdown(
    config: Arc<RwLock<Config>>,
    auth: Arc<AuthState>,
    push: Arc<PushService>,
    shutdown: Arc<Notify>,
) {
    let state_path = match default_state_path() {
        Ok(path) => path,
        Err(err) => {
            tracing::warn!("alerts disabled: cannot resolve state path: {err:#}");
            return;
        }
    };
    run_loop(config, auth, push, state_path, shutdown).await;
}

/// Run the alert loop with an explicit state path (used by tests).
pub async fn run_loop(
    config: Arc<RwLock<Config>>,
    auth: Arc<AuthState>,
    push: Arc<PushService>,
    state_path: PathBuf,
    shutdown: Arc<Notify>,
) {
    let mut first = true;
    loop {
        let delay = if first {
            ALERT_FIRST_CHECK_DELAY_SECS
        } else {
            ALERT_CHECK_INTERVAL_SECS
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
            _ = shutdown.notified() => break,
        }
        first = false;
        check_once(&config, &auth, &push, &state_path).await;
    }
}

/// Run one alert pass now. Public so tests and manual triggers can reuse the
/// exact daemon logic.
pub async fn check_once(
    config: &Arc<RwLock<Config>>,
    auth: &AuthState,
    push: &PushService,
    state_path: &Path,
) {
    let cfg = config.read().expect("config poisoned").clone();
    if !cfg.alerts.enabled || !cfg.push.enabled {
        return;
    }
    let now = crate::push::envelope::unix_now();
    let today = day_number(now);
    let mut state = match load_state(state_path) {
        Ok(state) => state,
        Err(err) => {
            tracing::warn!("alerts state unreadable, starting fresh: {err:#}");
            AlertState::default()
        }
    };
    let mut changed = false;

    for alert in due_deadline_alerts(&cfg.alerts.deadlines, today, &state) {
        if send_alert(push, auth, &alert.title, &alert.content, "deadline").await {
            state.deadline_stages.insert(alert.key, alert.stage);
            changed = true;
        }
    }

    let probe_path = cfg
        .alerts
        .disk_path
        .clone()
        .or_else(|| crate::identity::data_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    match disk_usage(&probe_path) {
        Ok((used, free)) => match evaluate_disk(&state, now, used, cfg.alerts.disk_percent) {
            DiskDecision::Notify => {
                let title = "Disk space low".to_string();
                let content = format!(
                    "{} is {used}% full ({} free).",
                    probe_path.display(),
                    format_bytes(free)
                );
                if send_alert(push, auth, &title, &content, "disk").await {
                    state.disk_high = true;
                    state.disk_last_notified_unix = Some(now);
                    changed = true;
                }
            }
            DiskDecision::Reset => {
                state.disk_high = false;
                state.disk_last_notified_unix = None;
                changed = true;
            }
            DiskDecision::None => {}
        },
        Err(err) => tracing::debug!("disk alert check skipped: {err:#}"),
    }

    let due_update = state
        .last_update_check_unix
        .map(|last| now.saturating_sub(last) >= UPDATE_CHECK_SECS)
        .unwrap_or(true);
    if due_update {
        state.last_update_check_unix = Some(now);
        changed = true;
        match crate::update::fetch_latest_version("auto").await {
            Ok((latest, _source)) => {
                state.update_latest_version = Some(latest.clone());
                let current = crate::update::current_version();
                if crate::update::is_newer(&latest, current)
                    && state.update_notified_version.as_deref() != Some(latest.as_str())
                {
                    let title = format!("Raemote {latest} is available");
                    let content = format!("You are running {current}. Run `raemote update`.");
                    if send_alert(push, auth, &title, &content, "update").await {
                        state.update_notified_version = Some(latest);
                    }
                }
            }
            Err(err) => tracing::debug!("alert update check failed: {err:#}"),
        }
    }

    if changed && let Err(err) = save_state(state_path, &state) {
        tracing::warn!("failed to save alerts state: {err:#}");
    }
}

async fn send_alert(
    push: &PushService,
    auth: &AuthState,
    title: &str,
    content: &str,
    kind: &str,
) -> bool {
    let outcome = push
        .notify_all(
            auth,
            NotifyAllRequest {
                title: title.to_string(),
                content: content.to_string(),
                target: Some(NotifyTarget::Server),
                ttl_secs: None,
                collapse: None,
                private: false,
                dry_run: false,
            },
        )
        .await;
    if outcome.delivered > 0 {
        tracing::info!(
            kind,
            delivered = outcome.delivered,
            failed = outcome.failed,
            "built-in alert sent"
        );
        true
    } else if outcome.failed > 0 {
        tracing::warn!(
            kind,
            failed = outcome.failed,
            "built-in alert failed to send"
        );
        false
    } else {
        tracing::debug!(kind, "built-in alert skipped: no authorized push devices");
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates_dates() {
        assert_eq!(parse_date("1970-01-01").unwrap(), 0);
        assert_eq!(
            parse_date("2024-02-29").unwrap(),
            days_from_civil(2024, 2, 29)
        );
        assert!(parse_date("2023-02-29").is_err());
        assert!(parse_date("2024-13-01").is_err());
        assert!(parse_date("24-01-01").is_err());
        assert!(parse_date("2024-01-01x").is_err());
    }

    #[test]
    fn deadline_stages_fire_once() {
        let deadlines = vec![DeadlineConfig {
            name: "Backup".into(),
            date: "2026-01-10".into(),
        }];
        let due_day = parse_date("2026-01-10").unwrap();
        let mut state = AlertState::default();
        let alerts = due_deadline_alerts(&deadlines, due_day - 3, &state);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].stage, "7d");
        state
            .deadline_stages
            .insert(alerts[0].key.clone(), alerts[0].stage.clone());
        assert!(due_deadline_alerts(&deadlines, due_day - 2, &state).is_empty());
        let alerts = due_deadline_alerts(&deadlines, due_day, &state);
        assert_eq!(alerts[0].stage, "due");
        state
            .deadline_stages
            .insert(alerts[0].key.clone(), alerts[0].stage.clone());
        let alerts = due_deadline_alerts(&deadlines, due_day + 1, &state);
        assert_eq!(alerts[0].stage, "overdue");
        assert!(
            due_deadline_alerts(&deadlines, due_day + 30, &state)
                .iter()
                .all(|a| a.stage != "7d")
        );
    }

    #[test]
    fn disk_alert_has_cooldown_and_hysteresis() {
        let mut state = AlertState::default();
        assert_eq!(evaluate_disk(&state, 0, 50, 90), DiskDecision::None);
        assert_eq!(evaluate_disk(&state, 1000, 95, 90), DiskDecision::Notify);
        state.disk_high = true;
        state.disk_last_notified_unix = Some(1000);
        assert_eq!(evaluate_disk(&state, 2000, 95, 90), DiskDecision::None);
        assert_eq!(
            evaluate_disk(&state, 1000 + DISK_COOLDOWN_SECS, 95, 90),
            DiskDecision::Notify
        );
        assert_eq!(
            evaluate_disk(&state, 1000 + DISK_COOLDOWN_SECS, 84, 90),
            DiskDecision::Reset
        );
        assert_eq!(
            evaluate_disk(&state, 1000 + DISK_COOLDOWN_SECS, 87, 90),
            DiskDecision::None
        );
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }
}
