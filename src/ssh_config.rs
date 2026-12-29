//! Managed `Host` entries in `~/.ssh/config` for `raemote ssh --proxy`.
//!
//! `raemote ssh-config add [user@]<server>` writes one delimited block that
//! turns a server into a normal SSH host alias, so tools that speak SSH — git,
//! scp, sftp, rsync — work without repeating `ProxyCommand=...`. Everything
//! outside the `# >>> raemote: <alias> >>>` … `# <<< raemote: <alias> <<<`
//! markers is left byte-for-byte untouched, and updates are idempotent.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

/// One managed `~/.ssh/config` Host entry.
#[derive(Debug, Clone, Serialize)]
pub struct SshConfigEntry {
    /// The SSH host alias to use (`ssh <alias>`, `git clone <alias>:path`).
    pub alias: String,
    /// Full remote server node id.
    pub node: String,
    /// Explicit SSH username, when the target was `user@…`.
    pub user: Option<String>,
}

/// Path to the user's SSH config: `~/.ssh/config`.
pub fn config_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".ssh").join("config"))
}

/// Add or update a managed SSH host alias for `[user@]<node-id|nickname|prefix>`.
///
/// Without `alias`, the remembered nickname/display name is used when it is a
/// valid SSH host token, otherwise `raemote-<first 8 node id chars>`.
pub fn add(target: &str, alias: Option<&str>) -> Result<SshConfigEntry> {
    let (user, node_target) = split_target(target);
    let node = crate::connector::resolve_server(node_target).with_context(|| {
        format!(
            "could not resolve {node_target:?} (expected [user@]<node-id>, a unique \
             node-id prefix, or a nickname from `raemote servers list`)"
        )
    })?;
    let node = node.to_string();
    let alias = match alias {
        Some(alias) => alias.trim().to_string(),
        None => default_alias(&node),
    };
    add_in(&config_path()?, &alias, &node, user.as_deref())?;
    Ok(SshConfigEntry { alias, node, user })
}

/// Remove the managed block for `alias`. Returns `false` when none exists.
pub fn remove(alias: &str) -> Result<bool> {
    remove_in(&config_path()?, alias.trim())
}

/// List managed Host entries in `~/.ssh/config`.
pub fn list() -> Result<Vec<SshConfigEntry>> {
    list_in(&config_path()?)
}

fn split_target(target: &str) -> (Option<String>, &str) {
    match target.split_once('@') {
        Some((user, node)) if !user.is_empty() && !node.is_empty() => {
            (Some(user.to_string()), node)
        }
        _ => (None, target),
    }
}

fn default_alias(node: &str) -> String {
    let remembered = crate::connector::known_servers().ok().and_then(|servers| {
        servers
            .into_iter()
            .find(|server| server.node == node)
            .and_then(|server| server.nickname.or(server.server_name))
            .map(|name| name.trim().to_string())
            .filter(|name| validate_alias(name).is_ok())
    });
    remembered.unwrap_or_else(|| format!("raemote-{}", &node[..node.len().min(8)]))
}

fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.len() > 64 {
        anyhow::bail!("SSH alias must be 1–64 characters");
    }
    if !alias
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        anyhow::bail!("SSH alias {alias:?} may only contain letters, digits, '.', '_' and '-'");
    }
    if !alias
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        anyhow::bail!("SSH alias {alias:?} must start with a letter or digit");
    }
    Ok(())
}

fn validate_user(user: &str) -> Result<()> {
    if user.is_empty()
        || user.len() > 64
        || user
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        anyhow::bail!("invalid SSH user {user:?}");
    }
    Ok(())
}

const START_MARKER: &str = "# >>> raemote: ";
const END_MARKER: &str = "# <<< raemote: ";

fn render_block(alias: &str, node: &str, user: Option<&str>) -> String {
    let mut out = format!("{START_MARKER}{alias} >>>\nHost {alias}\n");
    if let Some(user) = user {
        out.push_str(&format!("    User {user}\n"));
    }
    out.push_str(&format!(
        "    ProxyCommand raemote ssh --proxy {node}\n{END_MARKER}{alias} <<<\n"
    ));
    out
}

struct Block {
    alias: String,
    /// Byte offset of the opening marker line.
    start: usize,
    /// Like `start`, plus one preceding blank separator line when present.
    remove_start: usize,
    /// Byte offset just past the closing marker line.
    end: usize,
    node: String,
    user: Option<String>,
}

fn marker_alias(line: &str, open: bool) -> Option<&str> {
    let trimmed = line.trim();
    if open {
        let rest = trimmed.strip_prefix(START_MARKER)?;
        rest.strip_suffix(" >>>").map(str::trim)
    } else {
        let rest = trimmed.strip_prefix(END_MARKER)?;
        rest.strip_suffix(" <<<").map(str::trim)
    }
}

fn find_blocks(text: &str) -> Result<Vec<Block>> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut starts = Vec::with_capacity(lines.len());
    let mut offset = 0;
    for line in &lines {
        starts.push(offset);
        offset += line.len();
    }

    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some(alias) = marker_alias(lines[i], true) {
            let start_i = i;
            let mut close_i = None;
            for (j, line) in lines.iter().enumerate().skip(i + 1) {
                if marker_alias(line, true).is_some() {
                    anyhow::bail!(
                        "malformed raemote block in SSH config (nested start marker at line {})",
                        j + 1
                    );
                }
                if let Some(close_alias) = marker_alias(line, false) {
                    if close_alias != alias {
                        anyhow::bail!(
                            "malformed raemote block in SSH config (opening {alias:?} closed by {close_alias:?})"
                        );
                    }
                    close_i = Some(j);
                    break;
                }
            }
            let Some(close_i) = close_i else {
                anyhow::bail!(
                    "malformed raemote block in SSH config (no closing marker for {alias:?})"
                );
            };

            let mut node = String::new();
            let mut user = None;
            for line in &lines[start_i + 1..close_i] {
                let trimmed = line.trim();
                if let Some(value) = trimmed.strip_prefix("User ") {
                    user = Some(value.trim().to_string());
                } else if trimmed.starts_with("ProxyCommand ")
                    && let Some(last) = trimmed.split_whitespace().last()
                {
                    node = last.to_string();
                }
            }

            let start = starts[start_i];
            let remove_start = if start_i > 0 && lines[start_i - 1].trim().is_empty() {
                starts[start_i - 1]
            } else {
                start
            };
            blocks.push(Block {
                alias: alias.to_string(),
                start,
                remove_start,
                end: starts[close_i] + lines[close_i].len(),
                node,
                user,
            });
            i = close_i + 1;
        } else if marker_alias(lines[i], false).is_some() {
            anyhow::bail!(
                "malformed raemote block in SSH config (closing marker at line {} without an opening)",
                i + 1
            );
        } else {
            i += 1;
        }
    }
    Ok(blocks)
}

fn unmanaged_host_collision(text: &str, blocks: &[Block], alias: &str) -> bool {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        if blocks
            .iter()
            .any(|block| line_start >= block.start && line_start < block.end)
        {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if !first.eq_ignore_ascii_case("Host") {
            continue;
        }
        if tokens.any(|pattern| pattern.eq_ignore_ascii_case(alias)) {
            return true;
        }
    }
    false
}

fn read_config(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn write_config(path: &Path, text: &str) -> Result<()> {
    // Follow a symlinked ~/.ssh/config (common dotfile setups) instead of
    // replacing the link with a regular file.
    let target = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::canonicalize(path)
            .with_context(|| format!("failed to resolve symlink {}", path.display()))?,
        _ => path.to_path_buf(),
    };
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent directory", target.display()))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        crate::identity::restrict(parent, 0o700);
    }
    #[cfg(unix)]
    let mode = std::fs::metadata(&target)
        .ok()
        .map(|meta| {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        })
        .unwrap_or(0o600);
    #[cfg(not(unix))]
    let mode = 0o600;

    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(".{file_name}.raemote.{}.tmp", std::process::id()));
    std::fs::write(&tmp, text).with_context(|| format!("failed to write {}", tmp.display()))?;
    crate::identity::restrict(&tmp, mode);
    if let Err(err) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to replace {}", target.display()));
    }
    Ok(())
}

fn add_in(path: &Path, alias: &str, node: &str, user: Option<&str>) -> Result<()> {
    validate_alias(alias)?;
    if let Some(user) = user {
        validate_user(user)?;
    }
    let text = read_config(path)?;
    let blocks = find_blocks(&text)?;
    let rendered = render_block(alias, node, user);

    let updated = if let Some(existing) = blocks
        .iter()
        .find(|block| block.alias.eq_ignore_ascii_case(alias))
    {
        let mut out = String::with_capacity(text.len() + rendered.len());
        out.push_str(&text[..existing.start]);
        out.push_str(&rendered);
        out.push_str(&text[existing.end..]);
        out
    } else {
        if unmanaged_host_collision(&text, &blocks, alias) {
            anyhow::bail!(
                "{} already defines Host {alias:?} outside raemote's managed block; \
                 choose another name with --alias",
                path.display()
            );
        }
        let mut out = text;
        if !out.is_empty() {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
        }
        out.push_str(&rendered);
        out
    };
    write_config(path, &updated)
}

fn remove_in(path: &Path, alias: &str) -> Result<bool> {
    let text = read_config(path)?;
    let blocks = find_blocks(&text)?;
    let Some(block) = blocks
        .iter()
        .find(|block| block.alias.eq_ignore_ascii_case(alias))
    else {
        return Ok(false);
    };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..block.remove_start]);
    out.push_str(&text[block.end..]);
    write_config(path, &out)?;
    Ok(true)
}

fn list_in(path: &Path) -> Result<Vec<SshConfigEntry>> {
    let text = read_config(path)?;
    let blocks = find_blocks(&text)?;
    Ok(blocks
        .into_iter()
        .map(|block| SshConfigEntry {
            alias: block.alias,
            node: block.node,
            user: block.user,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "0123456789abcdef";

    #[test]
    fn add_creates_file_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".ssh").join("config");

        add_in(&path, "machine_1", NODE, Some("alice")).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            first,
            format!(
                "# >>> raemote: machine_1 >>>\nHost machine_1\n    User alice\n    \
                 ProxyCommand raemote ssh --proxy {NODE}\n# <<< raemote: machine_1 <<<\n"
            )
        );

        add_in(&path, "machine_1", NODE, Some("bob")).unwrap();
        let second = std::fs::read_to_string(&path).unwrap();
        assert_eq!(second.matches("Host machine_1").count(), 1);
        assert!(second.contains("User bob"));
        assert_eq!(list_in(&path).unwrap().len(), 1);
    }

    #[test]
    fn add_preserves_existing_content_and_remove_restores_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let original = "Host mybox\n    HostName 10.0.0.5\n    User me\n";
        std::fs::write(&path, original).unwrap();

        add_in(&path, "machine_1", NODE, None).unwrap();
        let with_entry = std::fs::read_to_string(&path).unwrap();
        assert!(with_entry.starts_with(original));
        assert!(with_entry.contains("Host machine_1"));
        let block = with_entry.strip_prefix(original).unwrap();
        assert!(!block.contains("User "));

        assert!(remove_in(&path, "machine_1").unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert!(!remove_in(&path, "machine_1").unwrap());
    }

    #[test]
    fn unmanaged_host_collision_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let original = "Host machine_1\n    HostName 10.0.0.5\n";
        std::fs::write(&path, original).unwrap();

        let err = add_in(&path, "machine_1", NODE, None).unwrap_err();
        assert!(err.to_string().contains("--alias"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        add_in(&path, "raemote-machine_1", NODE, None).unwrap();
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.starts_with(original));
    }

    #[test]
    fn list_reads_blocks_and_user() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        add_in(&path, "box-a", NODE, Some("alice")).unwrap();
        add_in(&path, "box-b", "fedcba9876543210", None).unwrap();

        let entries = list_in(&path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].alias, "box-a");
        assert_eq!(entries[0].node, NODE);
        assert_eq!(entries[0].user.as_deref(), Some("alice"));
        assert_eq!(entries[1].alias, "box-b");
        assert_eq!(entries[1].node, "fedcba9876543210");
        assert_eq!(entries[1].user, None);
    }

    #[test]
    fn invalid_alias_and_user_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        for alias in ["", "has space", "wild*", "-leading", "a/b"] {
            assert!(add_in(&path, alias, NODE, None).is_err(), "{alias:?}");
        }
        assert!(add_in(&path, "ok", NODE, Some("bad user")).is_err());
        assert!(add_in(&path, "ok", NODE, Some("bad#user")).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn malformed_managed_block_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let original = "# >>> raemote: half >>>\nHost half\n";
        std::fs::write(&path, original).unwrap();
        assert!(add_in(&path, "machine_1", NODE, None).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_stays_a_symlink() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("dotfiles-ssh-config");
        std::fs::write(&real, "Host keep\n").unwrap();
        let link = dir.path().join("config");
        symlink(&real, &link).unwrap();

        add_in(&link, "machine_1", NODE, None).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let text = std::fs::read_to_string(&real).unwrap();
        assert!(text.starts_with("Host keep\n"));
        assert!(text.contains("Host machine_1"));
    }
}
