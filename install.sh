#!/bin/sh
# raemote server installer
#
#   curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh | sh
#
# Downloads the latest release (newest of Gitee and GitHub), verifies its
# SHA-256, installs `raemote` + `raemoted` into ~/.local/bin, installs and
# starts the background service, and prints the pairing URI.
#
# Re-running upgrades in place. The new binaries are written first and the
# running daemon is then restarted onto them. When the upgrade is started from
# an SSH session that raemoted itself carries, the restart is handed to a
# detached worker and deferred until live sessions end: the installer (and the
# SSH session) is never cut in half, and the daemon always comes back.
#
# Uninstall:
#   curl -fsSL .../install.sh | sh -s -- --uninstall [--purge]
set -eu

# The installer drives the CLI internally. Do not let those calls run the
# daily release check (or print an update prompt in the middle of an install).
RAEMOTE_NO_UPDATE_CHECK=1
export RAEMOTE_NO_UPDATE_CHECK

# ---------------------------------------------------------------------------
# Defaults (all overridable via env or flags)
# ---------------------------------------------------------------------------
GITEE_REPO="${RAEMOTE_GITEE_REPO:-pppkin/raemote_cli}"
GITHUB_REPO="${RAEMOTE_GITHUB_REPO:-raemote/raemote_cli}"
SOURCE="${RAEMOTE_SOURCE:-auto}"          # auto | gitee | github
BIN_DIR="${RAEMOTE_BIN_DIR:-$HOME/.local/bin}"
TAG="${RAEMOTE_TAG:-}"
BASE_URL_OVERRIDE="${RAEMOTE_BASE_URL:-}"

DO_SERVICE=1
if [ "${RAEMOTE_NO_SERVICE:-0}" = "1" ]; then DO_SERVICE=0; fi
PROXY=""
UNINSTALL=0
PURGE=0
DRY_RUN=0
JSON=0
QUIET=0
RESTART_NOW=0

# How long the detached update worker waits for live sessions to end before
# restarting the daemon anyway. 0 means "restart now".
ACTIVATE_GRACE="${RAEMOTE_ACTIVATE_GRACE_SECS:-900}"

BACKUP_DIR="$HOME/.raemote/previous-bin"
UPDATE_LOG="$HOME/.raemote/update.log"
LEGACY_UPDATER="$HOME/.raemote/update.sh"

BASE_URL=""
ASSET=""

# ---------------------------------------------------------------------------
# Logging / helpers
# ---------------------------------------------------------------------------
log()  { [ "$QUIET" = 1 ] || printf '%s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# Platform-specific recovery hints for a daemon that failed to come up.
service_hint() {
    if have launchctl; then
        printf '  macOS: the LaunchAgent needs an active GUI session at the console.\n'
        printf '         Check: launchctl print gui/%s/com.raemote.raemoted\n' "$(id -u)"
    elif have systemctl; then
        printf '  Linux: check: systemctl --user status raemoted\n'
        printf '         journalctl --user -u raemoted -n 50 --no-pager\n'
        printf '         If the user manager is unavailable: loginctl enable-linger %s\n' "$(id -un)"
    fi
    printf '  Logs:  %s/raemote logs -n 100\n' "$BIN_DIR"
}

usage() {
    cat >&2 <<'EOF'
raemote installer

Options:
  --source gitee|github|auto   Where to fetch releases (default: auto)
  --tag TAG                    Pin a release tag instead of latest
  --base-url URL               Override the download base URL (testing)
  --bin-dir DIR                Install directory (default: ~/.local/bin)
  --no-service                 Install binaries only; don't set up the service
  --proxy URL                  Set [network] proxy in the config
  --restart-now                Restart the daemon now instead of waiting for
                               live sessions to end (drops them)
  --uninstall                  Stop the service and remove the binaries
  --purge                      With --uninstall, also delete ~/.raemote
  --dry-run                    Resolve and print what would happen
  --json                       Emit a machine-readable summary
  --quiet                      Suppress progress output
  -h, --help                   Show this help

Env: RAEMOTE_SOURCE RAEMOTE_TAG RAEMOTE_BASE_URL RAEMOTE_BIN_DIR
     RAEMOTE_NO_SERVICE RAEMOTE_GITEE_REPO RAEMOTE_GITHUB_REPO
     RAEMOTE_ACTIVATE_GRACE_SECS (default 900)
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        --source)     SOURCE="${2:?--source needs a value}"; shift 2 ;;
        --tag)        TAG="${2:?--tag needs a value}"; shift 2 ;;
        --base-url)   BASE_URL_OVERRIDE="${2:?--base-url needs a value}"; shift 2 ;;
        --bin-dir)    BIN_DIR="${2:?--bin-dir needs a value}"; shift 2 ;;
        --no-service) DO_SERVICE=0; shift ;;
        --proxy)      PROXY="${2:?--proxy needs a value}"; shift 2 ;;
        --restart-now) RESTART_NOW=1; shift ;;
        --uninstall)  UNINSTALL=1; shift ;;
        --purge)      PURGE=1; shift ;;
        --dry-run)    DRY_RUN=1; shift ;;
        --json)       JSON=1; shift ;;
        --quiet)      QUIET=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            die "unknown argument: $1 (try --help)" ;;
    esac
done

case "$BIN_DIR" in
    "~"*) BIN_DIR="$HOME${BIN_DIR#\~}" ;;
esac

case "$ACTIVATE_GRACE" in
    ''|*[!0-9]*) die "RAEMOTE_ACTIVATE_GRACE_SECS must be a whole number of seconds" ;;
esac

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------
detect_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os" in
        Darwin) os_part=darwin ;;
        Linux)  os_part=linux ;;
        *) die "unsupported OS '$os' (supported: macOS, Linux)" ;;
    esac
    case "$arch" in
        arm64|aarch64) arch_part=arm64 ;;
        x86_64|amd64)  arch_part=x86_64 ;;
        *) die "unsupported architecture '$arch'" ;;
    esac
    case "$os_part-$arch_part" in
        darwin-arm64|darwin-x86_64|linux-x86_64|linux-arm64) ;;
        *) die "unsupported platform '$os_part-$arch_part'" ;;
    esac
    printf 'raemote-%s-%s' "$os_part" "$arch_part"
}

# ---------------------------------------------------------------------------
# Download helpers
# ---------------------------------------------------------------------------
download() { # url dest
    if have curl; then curl -fsSL "$1" -o "$2"
    elif have wget; then wget -q -O "$2" "$1"
    else die "need 'curl' or 'wget' to download"; fi
}

fetch() { # url -> stdout
    if have curl; then curl -fsSL "$1"
    elif have wget; then wget -q -O - "$1"
    else die "need 'curl' or 'wget' to download"; fi
}

sha256_of() {
    if have sha256sum; then sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then shasum -a 256 "$1" | cut -d' ' -f1
    else die "need 'sha256sum' or 'shasum' to verify"; fi
}

# Extract a string/number from the CLI's compact JSON without requiring jq.
json_string() { # json key
    printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n1
}
json_number() { # json key
    printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" | head -n1
}

daemon_status_json() {
    "$BIN_DIR/raemote" status --json 2>/dev/null || true
}

# Keep the binaries that are currently installed so the activation worker can
# restore them if the new daemon fails to start.
prepare_backup() {
    if [ -f "$BIN_DIR/raemote" ] && [ -f "$BIN_DIR/raemoted" ]; then
        mkdir -p "$HOME/.raemote"
        chmod 700 "$HOME/.raemote" 2>/dev/null || true
        mkdir -p "$BACKUP_DIR"
        chmod 700 "$BACKUP_DIR" 2>/dev/null || true
        cp "$BIN_DIR/raemote" "$BACKUP_DIR/raemote" || return 1
        cp "$BIN_DIR/raemoted" "$BACKUP_DIR/raemoted" || return 1
        "$BIN_DIR/raemote" --version >"$BACKUP_DIR/version" 2>/dev/null || true
        return 0
    fi
    rm -rf "$BACKUP_DIR"
}

# Releases before `service activate` existed cannot defer their own restart.
# Keep a small shell fallback so `--tag <old-release>` still installs safely.
write_legacy_updater() {
    mkdir -p "$HOME/.raemote"
    cat > "$LEGACY_UPDATER" <<'EOS'
#!/bin/sh
# Fallback activator for releases that predate `raemote service activate`.
set -eu
: "${BIN_DIR:?}" "${GRACE:?}"

# Linux: move into a new session so the restart survives an SSH disconnect.
# macOS has no setsid(1); nohup (from the caller) is the best effort there.
if [ "${RAEMOTE_DETACHED:-0}" != 1 ] && command -v setsid >/dev/null 2>&1; then
    RAEMOTE_DETACHED=1 exec setsid sh "$0" "$@"
fi

deadline=$(( $(date +%s) + GRACE ))
while :; do
    if ! "$BIN_DIR/raemote" status --json >/dev/null 2>&1; then
        break
    fi
    active=$("$BIN_DIR/raemote" status --json 2>/dev/null \
        | sed -n 's/.*"active_connections"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' \
        | head -n1)
    if [ "${active:-0}" -eq 0 ]; then
        break
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
        break
    fi
    sleep 1
done

"$BIN_DIR/raemote" service uninstall >/dev/null 2>&1 || true
"$BIN_DIR/raemote" stop >/dev/null 2>&1 || true
"$BIN_DIR/raemote" service install || exit 1

i=0
while [ "$i" -lt 120 ]; do
    if "$BIN_DIR/raemote" status --json >/dev/null 2>&1; then
        exit 0
    fi
    i=$((i + 1))
    sleep 0.5
done
echo "raemote update: daemon did not come up" >&2
exit 1
EOS
    chmod 700 "$LEGACY_UPDATER"
}

supports_activation() {
    "$BIN_DIR/raemote" service activate --help >/dev/null 2>&1
}

# Restart onto the installed binaries. Detached mode is used when a live
# session would otherwise be cut: the worker waits for it to end and restarts
# afterwards, so the install always completes and the daemon always returns.
run_activation() { # grace inline|detached
    _grace="$1"
    _mode="$2"
    mkdir -p "$HOME/.raemote"
    chmod 700 "$HOME/.raemote" 2>/dev/null || true

    if supports_activation; then
        if [ "$_mode" = detached ]; then
            nohup "$BIN_DIR/raemote" service activate --daemonize \
                --grace-secs "$_grace" --backup-dir "$BACKUP_DIR" \
                >"$UPDATE_LOG" 2>&1 </dev/null &
        else
            "$BIN_DIR/raemote" service activate \
                --grace-secs "$_grace" --backup-dir "$BACKUP_DIR"
        fi
    else
        write_legacy_updater
        if [ "$_mode" = detached ]; then
            # macOS has no setsid(1), and an old release has no detaching
            # worker. Hand the job to launchd, which outlives the SSH session.
            if have launchctl; then
                _label="com.raemote.update.$$"
                if launchctl submit -l "$_label" \
                    -o "$UPDATE_LOG" -e "$UPDATE_LOG" -- \
                    /usr/bin/env HOME="$HOME" BIN_DIR="$BIN_DIR" \
                    GRACE="$_grace" BACKUP_DIR="$BACKUP_DIR" \
                    /bin/sh "$LEGACY_UPDATER" >/dev/null 2>&1; then
                    return 0
                fi
                warn "launchctl submit failed; falling back to nohup"
            fi
            BIN_DIR="$BIN_DIR" GRACE="$_grace" BACKUP_DIR="$BACKUP_DIR" \
                nohup sh "$LEGACY_UPDATER" >"$UPDATE_LOG" 2>&1 </dev/null &
        else
            BIN_DIR="$BIN_DIR" GRACE="$_grace" BACKUP_DIR="$BACKUP_DIR" \
                sh "$LEGACY_UPDATER"
        fi
    fi
}

# ---------------------------------------------------------------------------
# Release resolution (no version pinning: always the latest)
# ---------------------------------------------------------------------------
latest_tag() { # release-api-url -> tag_name
    _json=$(fetch "$1" 2>/dev/null) || return 1
    _tag=$(printf '%s' "$_json" \
        | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' \
        | head -n1 \
        | sed 's/.*"\([^"]*\)"$/\1/') || true
    [ -n "$_tag" ] || return 1
    printf '%s' "$_tag"
}

# Exit 0 when release tag $1 is newer than $2 (numeric major.minor.patch).
version_newer() { # candidate current
    awk -v a="$1" -v b="$2" '
        BEGIN {
            sub(/^v/, "", a); sub(/[-+].*$/, "", a); split(a, x, ".")
            sub(/^v/, "", b); sub(/[-+].*$/, "", b); split(b, y, ".")
            for (i = 1; i <= 3; i++) {
                xi = x[i] + 0; yi = y[i] + 0
                if (xi > yi) exit 0
                if (xi < yi) exit 1
            }
            exit 1
        }
    '
}

gitee_base() {
    if [ -n "$TAG" ]; then
        _tag="$TAG"
    else
        _tag=$(latest_tag "https://gitee.com/api/v5/repos/$GITEE_REPO/releases/latest") || return 1
    fi
    printf 'https://gitee.com/%s/releases/download/%s' "$GITEE_REPO" "$_tag"
}

github_base() {
    if [ -n "$TAG" ]; then
        printf 'https://github.com/%s/releases/download/%s' "$GITHUB_REPO" "$TAG"
    else
        # GitHub redirects this to the latest release's asset.
        printf 'https://github.com/%s/releases/latest/download' "$GITHUB_REPO"
    fi
}

# Pick the newest release across both mirrors. Gitee is a mirror and can lag
# behind GitHub when its sync job fails; on equal tags prefer Gitee (faster
# downloads for users who reach it).
auto_base() {
    if [ -n "$TAG" ]; then
        gitee_base
        return
    fi
    _gitee_tag=$(latest_tag "https://gitee.com/api/v5/repos/$GITEE_REPO/releases/latest" 2>/dev/null) || _gitee_tag=""
    _github_tag=$(latest_tag "https://api.github.com/repos/$GITHUB_REPO/releases/latest" 2>/dev/null) || _github_tag=""
    if [ -n "$_gitee_tag" ] && [ -n "$_github_tag" ]; then
        if version_newer "$_github_tag" "$_gitee_tag"; then
            printf 'https://github.com/%s/releases/download/%s' "$GITHUB_REPO" "$_github_tag"
        else
            printf 'https://gitee.com/%s/releases/download/%s' "$GITEE_REPO" "$_gitee_tag"
        fi
    elif [ -n "$_gitee_tag" ]; then
        printf 'https://gitee.com/%s/releases/download/%s' "$GITEE_REPO" "$_gitee_tag"
    elif [ -n "$_github_tag" ]; then
        printf 'https://github.com/%s/releases/download/%s' "$GITHUB_REPO" "$_github_tag"
    else
        return 1
    fi
}

resolve_base() {
    if [ -n "$BASE_URL_OVERRIDE" ]; then
        BASE_URL="$BASE_URL_OVERRIDE"
        return
    fi
    case "$SOURCE" in
        gitee)  BASE_URL=$(gitee_base) || die "could not find a release on Gitee ($GITEE_REPO)" ;;
        github) BASE_URL=$(github_base) ;;
        auto)
            if ! BASE_URL=$(auto_base); then
                log "Release lookup failed on Gitee and GitHub; trying GitHub latest"
                BASE_URL=$(github_base)
            fi
            ;;
        *) die "invalid --source '$SOURCE' (expected auto|gitee|github)" ;;
    esac
}

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------
do_uninstall() {
    log "uninstalling raemote..."
    if [ -x "$BIN_DIR/raemote" ]; then
        "$BIN_DIR/raemote" service uninstall >/dev/null 2>&1 || true
    fi
    rm -f "$BIN_DIR/raemote" "$BIN_DIR/raemoted"
    if [ "$PURGE" = 1 ]; then
        rm -rf "$HOME/.raemote"
        log "removed ~/.raemote"
    fi
    log "uninstalled."
    if [ "$JSON" = 1 ]; then
        if [ "$PURGE" = 1 ]; then _purged=true; else _purged=false; fi
        printf '{"uninstalled":true,"purged":%s}\n' "$_purged"
    fi
    exit 0
}
if [ "$UNINSTALL" = 1 ]; then
    do_uninstall
fi

# ---------------------------------------------------------------------------
# Resolve + preflight
# ---------------------------------------------------------------------------
ASSET="$(detect_target).tar.gz"
resolve_base

log "raemote installer"
log "  platform : $ASSET"
log "  source   : $BASE_URL"

if [ "$DRY_RUN" = 1 ]; then
    log "  bin dir  : $BIN_DIR"
    log "  service  : $([ "$DO_SERVICE" = 1 ] && echo yes || echo no)"
    if [ -n "$PROXY" ]; then log "  proxy    : $PROXY"; fi
    log "dry run: nothing downloaded or installed."
    if [ "$JSON" = 1 ]; then
        printf '{"dry_run":true,"asset":"%s","base_url":"%s","bin_dir":"%s"}\n' \
            "$ASSET" "$BASE_URL" "$BIN_DIR"
    fi
    exit 0
fi

# ---------------------------------------------------------------------------
# Download + verify
# ---------------------------------------------------------------------------
tmp=$(mktemp -d 2>/dev/null || mktemp -d -t raemote)
trap 'rm -rf "$tmp"' EXIT INT TERM

log "downloading $ASSET ..."
download "$BASE_URL/$ASSET" "$tmp/$ASSET" || die "failed to download $BASE_URL/$ASSET"

log "verifying checksum ..."
download "$BASE_URL/checksums.txt" "$tmp/checksums.txt" || die "failed to download checksums.txt"
expected=$(awk -v f="$ASSET" '{n=$2; sub(/^\*/,"",n); if (n==f) {print $1; exit}}' "$tmp/checksums.txt")
[ -n "$expected" ] || die "no checksum found for $ASSET"
actual=$(sha256_of "$tmp/$ASSET")
[ "$expected" = "$actual" ] || die "checksum mismatch for $ASSET (expected $expected, got $actual)"

tar -xzf "$tmp/$ASSET" -C "$tmp" || die "failed to extract $ASSET"
# Only regular files at the two expected names may be installed: a symlink
# member would be dereferenced by the copy below (even pointing outside the
# staging dir) and a script member would be executed by the --version probe.
for bin in raemote raemoted; do
    if [ -L "$tmp/$bin" ] || [ ! -f "$tmp/$bin" ]; then
        die "archive member '$bin' is not a regular file; refusing to install"
    fi
done

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
log "installing to $BIN_DIR ..."
mkdir -p "$BIN_DIR"

# Keep the current binaries first. The running daemon is deliberately left
# alone: replacing a binary on disk does not affect a process already running
# from the old inode. The restart happens later, from the detached worker.
prepare_backup || warn "could not back up the current binaries; the update will not be able to roll back"

# Stage both before replacing either, so a failed copy/download cannot leave
# one half of the pair updated.
for bin in raemote raemoted; do
    cp "$tmp/$bin" "$BIN_DIR/.$bin.new"
    chmod 0755 "$BIN_DIR/.$bin.new"
done
for bin in raemote raemoted; do
    mv "$BIN_DIR/.$bin.new" "$BIN_DIR/$bin"
    # Clear Gatekeeper quarantine on freshly downloaded binaries.
    if have xattr; then xattr -d com.apple.quarantine "$BIN_DIR/$bin" 2>/dev/null || true; fi
done

VERSION=$("$BIN_DIR/raemote" --version 2>/dev/null | awk '{print $NF}' || true)

# ---------------------------------------------------------------------------
# PATH
# ---------------------------------------------------------------------------
# Add BIN_DIR to the user's shell profiles so `raemote` works in new shells.
PATH_UPDATED=0
RC_HAS_PATH=0
path_line="export PATH=\"$BIN_DIR:\$PATH\""
shell_name=$(basename "${SHELL:-sh}")

add_to_profile() { # file
    rc="$1"
    if [ -e "$rc" ]; then
        if grep -qsF "$BIN_DIR" "$rc" 2>/dev/null; then
            RC_HAS_PATH=1
            return 0
        fi
    else
        # Don't create a profile for a shell the user doesn't run.
        case "$rc" in
            */.zshrc)  [ "$shell_name" = "zsh" ]  || return 0 ;;
            */.bashrc) [ "$shell_name" = "bash" ] || return 0 ;;
        esac
    fi
    {
        printf '\n# Added by the raemote installer\n'
        printf '%s\n' "$path_line"
    } >> "$rc" || { warn "could not update $rc"; return 0; }
    PATH_UPDATED=1
    RC_HAS_PATH=1
    log "added $BIN_DIR to PATH in $rc"
}

add_to_profile "$HOME/.zshrc"
add_to_profile "$HOME/.bashrc"

case ":$PATH:" in
    *":$BIN_DIR:"*)
        : # already usable in this session
        ;;
    *)
        log ""
        if [ "$PATH_UPDATED" = 1 ]; then
            log "Added $BIN_DIR to your PATH (~/.zshrc / ~/.bashrc)."
        elif [ "$RC_HAS_PATH" = 1 ]; then
            log "$BIN_DIR is already in your shell profile."
        else
            log "note: $BIN_DIR is not on your PATH."
        fi
        log "Reload your shell before running 'raemote':"
        log "    source ~/.zshrc     # or ~/.bashrc, or just open a new terminal"
        log "Until then, use the full path: $BIN_DIR/raemote"

        # Only wait when a human is at a terminal; a piped install
        # (`curl ... | sh`) must never read from stdin.
        if [ -t 0 ] && [ "${RAEMOTE_NO_PROMPT:-0}" != 1 ]; then
            printf 'Press Enter once your shell is reloaded to continue... ' >&2
            read -r _ || true
        fi
        ;;
esac

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
if [ ! -f "$HOME/.raemote/config.toml" ]; then
    log "creating default config ..."
    "$BIN_DIR/raemote" config init >/dev/null 2>&1 || true
fi
if [ -n "$PROXY" ]; then
    log "setting network.proxy = $PROXY"
    "$BIN_DIR/raemote" config set network.proxy "$PROXY" >/dev/null 2>&1 || \
        warn "could not set network.proxy"
fi

# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------
service_installed=false
activation="complete"
uri=""
node_id=""
status_json=$(daemon_status_json)

if [ "$DO_SERVICE" = 1 ]; then
    # Linux: enable linger before a deferred worker may have to finish after
    # this SSH session ends. Otherwise the user manager can disappear first and
    # `systemctl --user` would fail exactly when the restart is due.
    if have loginctl; then
        loginctl enable-linger "$(id -un)" >/dev/null 2>&1 || \
            warn "could not enable-linger; the service may stop when you log out"
    fi

    running_before=false
    if [ -n "$status_json" ]; then
        running_before=true
        node_id=$(json_string "$status_json" node_id)
    fi
    active=$(json_number "$status_json" active_connections)
    : "${active:=0}"

    if [ "$RESTART_NOW" = 1 ]; then
        grace=0
    else
        grace="$ACTIVATE_GRACE"
    fi

    if [ "$running_before" = true ] && [ "$active" -gt 0 ]; then
        # Do not run the restart in this shell: the daemon carries this SSH
        # session, so stopping it would kill the installer mid-way. The
        # detached worker survives that disconnect and finishes the update.
        if [ "$grace" -gt 0 ]; then
            activation="deferred"
            log "raemote ${VERSION:-?} is installed; $active live connection(s) still use the daemon."
            log "This session stays connected. The daemon switches to the new version"
            log "when every device disconnects (or after ${grace}s)."
            log "Exit this SSH session to apply now, or restart immediately (drops live sessions):"
            log "  $BIN_DIR/raemote service restart"
            log "Progress: $UPDATE_LOG"
        else
            activation="detached"
            log "raemote ${VERSION:-?} is installed; restarting the daemon now."
            log "This session will disconnect. The update continues in the background."
            log "Progress: $UPDATE_LOG"
        fi
        run_activation "$grace" detached
        service_installed=true
    else
        log "installing background service ..."
        if run_activation "$grace" inline; then
            service_installed=true
        else
            die "the daemon did not start on ${VERSION:-the new version} — the previous version is restored when possible.
$(service_hint)
  Details: $HOME/.raemote/update-status.json and $UPDATE_LOG
  Then retry: $BIN_DIR/raemote service install"
        fi

        status_json=$(daemon_status_json)
        if [ -n "$status_json" ]; then
            node_id=$(json_string "$status_json" node_id)
            qr_json=$("$BIN_DIR/raemote" qr --json 2>/dev/null || true)
            uri=$(json_string "$qr_json" uri)
        fi
    fi
else
    if [ -n "$status_json" ]; then
        activation="manual"
        log "note: raemoted is still running the previous version."
        log "Restart it to apply: $BIN_DIR/raemote restart"
    else
        activation="none"
    fi
fi

running=false
if [ -n "$(daemon_status_json)" ]; then running=true; fi

if [ "$JSON" = 1 ]; then
    printf '{"installed":true,"version":"%s","bin_dir":"%s","service":%s,"running":%s,"activation":"%s","node_id":"%s","uri":"%s"}\n' \
        "${VERSION:-unknown}" "$BIN_DIR" "$service_installed" "$running" "$activation" "$node_id" "$uri"
else
    log ""
    log "raemote ${VERSION:-?} installed into $BIN_DIR"
    if [ "$DO_SERVICE" = 1 ]; then
        if [ -n "$uri" ]; then
            log ""
            log "Next: install the Raemote app on your phone, open it,"
            log "tap +, and scan this QR code:"
            log ""
            "$BIN_DIR/raemote" qr >&2 || true
            log ""
            log "Or paste this link into the app's Manual Setup:"
            log "  $uri"
        elif [ "$activation" = deferred ] || [ "$activation" = detached ]; then
            log ""
            log "Once the new daemon is running, pair a new device with:"
            log "  $BIN_DIR/raemote qr"
        else
            log ""
            log "Next: show the pairing code with '$BIN_DIR/raemote qr'"
        fi
    else
        log "Start it with: $BIN_DIR/raemote start"
        log "Then show the pairing code with: $BIN_DIR/raemote qr"
    fi
fi
