#!/bin/sh
# Regression test for the upgrade path in install.sh.
#
# The bug this covers: an upgrade started from an SSH session that raemoted
# itself carries used to stop the daemon, which killed the installer halfway
# through. The new flow installs the binaries first, then hands the restart to
# a detached worker. These cases use a fake release and a fake `raemote`, so no
# real service, network, or launchd/systemd state is touched.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d 2>/dev/null || mktemp -d -t raemote-install-test)
trap 'rm -rf "$tmp"' EXIT INT TERM

os=$(uname -s)
case "$os" in
    Darwin) os_part=darwin ;;
    Linux) os_part=linux ;;
    *) echo "unsupported OS: $os" >&2; exit 1 ;;
esac
arch=$(uname -m)
case "$arch" in
    arm64|aarch64) arch_part=arm64 ;;
    x86_64|amd64) arch_part=x86_64 ;;
    *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac
asset="raemote-$os_part-$arch_part.tar.gz"

mkdir -p "$tmp/release" "$tmp/stage" "$tmp/bin" "$tmp/fakebin"

# Do not change the real user's lingering setting while testing.
cat > "$tmp/fakebin/loginctl" <<'EOS'
#!/bin/sh
exit 0
EOS
cat > "$tmp/fakebin/launchctl" <<'EOS'
#!/bin/sh
# Fake launchctl used only by the legacy-release case. `submit` runs the
# command after `--` in the background, like launchd would.
if [ "${1:-}" = "submit" ]; then
    shift
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
    shift || true
    "$@" >/dev/null 2>&1 &
    exit 0
fi
exit 0
EOS
chmod 755 "$tmp/fakebin/loginctl" "$tmp/fakebin/launchctl"

# Fake release APIs for the mirror-selection check. GITEE_TAG/GITHUB_TAG are
# read from files so one script can cover a lagging mirror and a tie.
REAL_CURL=$(command -v curl)
export REAL_CURL
cat > "$tmp/fakebin/curl" <<'EOS'
#!/bin/sh
url=""
for arg in "$@"; do
    case "$arg" in http://*|https://*) url="$arg" ;; esac
done
case "$url" in
    *gitee.com/api/v5/repos/pppkin/raemote_cli/releases/latest*)
        printf '{"tag_name":"%s"}\n' "$(cat "$FAKE_GITEE_TAG")" ;;
    *api.github.com/repos/raemote/raemote_cli/releases/latest*)
        printf '{"tag_name":"%s"}\n' "$(cat "$FAKE_GITHUB_TAG")" ;;
    *)
        exec "$REAL_CURL" "$@" ;;
esac
EOS
chmod 755 "$tmp/fakebin/curl"
mkdir -p "$tmp/mirror-home"
echo 'v0.4.2' > "$tmp/gitee-tag"
echo 'v0.5.0' > "$tmp/github-tag"
mirror_out=$(HOME="$tmp/mirror-home" FAKE_GITEE_TAG="$tmp/gitee-tag" \
    FAKE_GITHUB_TAG="$tmp/github-tag" PATH="$tmp/fakebin:$PATH" \
    "$root/install.sh" --dry-run --json)
case "$mirror_out" in
    *'github.com/raemote/raemote_cli/releases/download/v0.5.0'*) ;;
    *) echo "newer GitHub release not selected: $mirror_out" >&2; exit 1 ;;
esac
echo 'v0.5.0' > "$tmp/gitee-tag"
mirror_out=$(HOME="$tmp/mirror-home" FAKE_GITEE_TAG="$tmp/gitee-tag" \
    FAKE_GITHUB_TAG="$tmp/github-tag" PATH="$tmp/fakebin:$PATH" \
    "$root/install.sh" --dry-run --json)
case "$mirror_out" in
    *'gitee.com/pppkin/raemote_cli/releases/download/v0.5.0'*) ;;
    *) echo "tie did not prefer Gitee: $mirror_out" >&2; exit 1 ;;
esac

cat > "$tmp/stage/raemote" <<'EOS'
#!/bin/sh
set -eu
state="${FAKE_STATE:-$(cat "$HOME/.fake-state-path" 2>/dev/null || true)}"
: "${state:?}"
case "$*" in
    --version)
        echo "raemote 9.9.9"
        ;;
    "status --json")
        if [ -f "$state/down" ]; then
            exit 1
        fi
        active=0
        if [ -f "$state/active" ]; then
            active=1
        fi
        printf '{"node_id":"deadbeef","active_connections":%s}\n' "$active"
        ;;
    "qr --json")
        echo '{"uri":"raemote://bind?node=deadbeef&token=abc&exp=1"}'
        ;;
    "service activate --help")
        ;;
    "service activate"*)
        printf '%s\n' "$*" >> "$state/activate.log"
        ;;
    "config init"|"config set "*)
        ;;
    *)
        ;;
esac
EOS
cat > "$tmp/stage/raemoted" <<'EOS'
#!/bin/sh
exit 0
EOS
chmod 755 "$tmp/stage/raemote" "$tmp/stage/raemoted"

mkdir -p "$tmp/legacy-stage"
cat > "$tmp/legacy-stage/raemote" <<'EOS'
#!/bin/sh
set -eu
state="${FAKE_STATE:-$(cat "$HOME/.fake-state-path" 2>/dev/null || true)}"
: "${state:?}"
case "$*" in
    --version)
        echo "raemote 9.9.8"
        ;;
    "status --json")
        if [ -f "$state/down" ]; then
            exit 1
        fi
        active=0
        if [ -f "$state/active" ]; then
            active=1
        fi
        printf '{"node_id":"deadbeef","active_connections":%s}\n' "$active"
        ;;
    "qr --json")
        echo '{"uri":"raemote://bind?node=deadbeef&token=old&exp=1"}'
        ;;
    "service activate --help")
        exit 2
        ;;
    "service uninstall"|"stop"|"service install")
        printf '%s\n' "$*" >> "$state/legacy.log"
        ;;
    "config init"|"config set "*)
        ;;
    *)
        ;;
esac
EOS
cat > "$tmp/legacy-stage/raemoted" <<'EOS'
#!/bin/sh
exit 0
EOS
chmod 755 "$tmp/legacy-stage/raemote" "$tmp/legacy-stage/raemoted"

mkdir -p "$tmp/legacy-release"
tar -C "$tmp/legacy-stage" -czf "$tmp/legacy-release/$asset" raemote raemoted
if command -v sha256sum >/dev/null 2>&1; then
    ( cd "$tmp/legacy-release" && sha256sum "$asset" > checksums.txt )
else
    ( cd "$tmp/legacy-release" && shasum -a 256 "$asset" > checksums.txt )
fi

tar -C "$tmp/stage" -czf "$tmp/release/$asset" raemote raemoted
if command -v sha256sum >/dev/null 2>&1; then
    ( cd "$tmp/release" && sha256sum "$asset" > checksums.txt )
else
    ( cd "$tmp/release" && shasum -a 256 "$asset" > checksums.txt )
fi

install_case() { # name setup-command args...
    _name=$1
    _setup=$2
    shift 2
    _home="$tmp/home-$_name"
    _state="$tmp/state-$_name"
    mkdir -p "$_home" "$_state"
    printf '%s\n' "$_state" > "$_home/.fake-state-path"
    eval "$_setup"
    _release=${RAEMOTE_TEST_RELEASE:-$tmp/release}
    HOME="$_home" FAKE_STATE="$_state" PATH="$tmp/fakebin:$PATH" \
        "$root/install.sh" --bin-dir "$tmp/bin" --base-url "file://$_release" \
        --json "$@" >"$_state/out.json" 2>"$_state/err.log" </dev/null
}

wait_for_log() { # file
    i=0
    while [ "$i" -lt 40 ]; do
        [ -f "$1" ] && return 0
        i=$((i + 1))
        sleep 0.05
    done
    return 1
}

# A live connection (the raemote SSH session itself) defers the restart.
install_case deferred 'touch "$tmp/state-deferred/active"'
grep -q '"activation":"deferred"' "$tmp/state-deferred/out.json"
wait_for_log "$tmp/state-deferred/activate.log"
grep -q -- '--daemonize' "$tmp/state-deferred/activate.log"
grep -q -- '--grace-secs 900' "$tmp/state-deferred/activate.log"

# No live connection: activation happens inline and the installer can report
# the pairing URI it would normally print after a restart.
install_case inline ':'
grep -q '"activation":"complete"' "$tmp/state-inline/out.json"
grep -q '"uri":"raemote://' "$tmp/state-inline/out.json"
grep -q -- '--grace-secs 900' "$tmp/state-inline/activate.log"
if grep -q -- '--daemonize' "$tmp/state-inline/activate.log"; then
    echo "inline activation must not detach" >&2
    exit 1
fi

# --restart-now still detaches when a session is live; it merely sets the
# grace to zero instead of waiting.
install_case now 'touch "$tmp/state-now/active"' --restart-now
grep -q '"activation":"detached"' "$tmp/state-now/out.json"
wait_for_log "$tmp/state-now/activate.log"
grep -q -- '--daemonize' "$tmp/state-now/activate.log"
grep -q -- '--grace-secs 0' "$tmp/state-now/activate.log"

# Releases before `service activate` existed use the shell fallback. It must
# still detach and finish the uninstall/install sequence after the session is
# gone (here: after the caller returns).
RAEMOTE_TEST_RELEASE="$tmp/legacy-release" RAEMOTE_ACTIVATE_GRACE_SECS=0 \
    install_case legacy 'touch "$tmp/state-legacy/active"'
grep -q '"version":"9.9.8"' "$tmp/state-legacy/out.json"
grep -q '"activation":"detached"' "$tmp/state-legacy/out.json"
wait_for_log "$tmp/state-legacy/legacy.log"
grep -q 'service install' "$tmp/state-legacy/legacy.log"

echo "install upgrade cases passed"
