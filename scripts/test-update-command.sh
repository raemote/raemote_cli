#!/bin/sh
# Regression test for `raemote update` and the once-a-day release hint.
#
# Uses file:// release/installer fixtures, so it never touches the network or
# installs anything.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

cargo build --quiet --bin raemote
bin="$root/target/debug/raemote"

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t raemote-update-test)
trap 'rm -rf "$tmp"' EXIT INT TERM

printf '%s\n' '{"tag_name":"v9.9.9"}' > "$tmp/newer.json"
printf '%s\n' '{"tag_name":"v0.0.1"}' > "$tmp/older.json"
printf '%s\n' \
    '#!/bin/sh' \
    '# raemote installer (fake)' \
    'printf "%s\\n" "$*" > "$FAKE_INSTALL_LOG"' \
    'exit 0' > "$tmp/install.sh"

echo '>> update --check'
out=$(RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" "$bin" update --check --json)
case "$out" in
    *'"latest":"9.9.9"'*'"update_available":true'*) ;;
    *) echo "unexpected check output: $out" >&2; exit 1 ;;
esac

echo '>> update through the fake installer'
home=$(mktemp -d)
log="$tmp/install.log"
default_bin="$home/.local/bin"
mkdir -p "$default_bin"
cp "$bin" "$default_bin/raemote"
HOME="$home" \
    FAKE_INSTALL_LOG="$log" \
    RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" \
    RAEMOTE_INSTALL_SCRIPT_URL="file://$tmp/install.sh" \
    "$default_bin/raemote" update >/dev/null
grep -q -- '--bin-dir '"$default_bin" "$log"
grep -q -- '--source auto' "$log"

echo '>> custom directory needs --no-confirm in a non-interactive shell'
custom="$tmp/custom"
mkdir -p "$custom"
cp "$bin" "$custom/raemote"

custom_log="$tmp/custom-install.log"
custom_out=$(HOME="$home" FAKE_INSTALL_LOG="$custom_log" \
    RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" \
    RAEMOTE_INSTALL_SCRIPT_URL="file://$tmp/install.sh" \
    "$custom/raemote" update --no-confirm 2>&1 >/dev/null)
case "$custom_out" in
    *'not the default'*) ;;
    *) echo "custom-directory note missing: $custom_out" >&2; exit 1 ;;
esac
grep -q -- '--bin-dir '"$custom" "$custom_log"

set +e
custom_err=$(HOME="$home" \
    RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" \
    RAEMOTE_INSTALL_SCRIPT_URL="file://$tmp/install.sh" \
    "$custom/raemote" update </dev/null 2>&1)
custom_status=$?
set -e
[ "$custom_status" -ne 0 ]
case "$custom_err" in
    *'--no-confirm'*) ;;
    *) echo "non-interactive refusal missing hint: $custom_err" >&2; exit 1 ;;
esac

if [ "$(id -u)" -ne 0 ]; then
    echo '>> custom directory must be writable'
    readonly_dir="$tmp/unwritable"
    mkdir -p "$readonly_dir"
    cp "$bin" "$readonly_dir/raemote"
    chmod 500 "$readonly_dir"
    set +e
    readonly_err=$(HOME="$home" RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" \
        "$readonly_dir/raemote" update --no-confirm 2>&1)
    readonly_status=$?
    set -e
    chmod 700 "$readonly_dir"
    [ "$readonly_status" -ne 0 ]
    case "$readonly_err" in
        *'cannot write'*) ;;
        *) echo "unwritable-directory error missing: $readonly_err" >&2; exit 1 ;;
    esac
fi

echo '>> already up to date is a no-op'
out=$(RAEMOTE_UPDATE_CHECK_URL="file://$tmp/older.json" "$bin" update --check --json)
case "$out" in
    *'"update_available":false'*) ;;
    *) echo "unexpected up-to-date output: $out" >&2; exit 1 ;;
esac
rm -f "$log"
RAEMOTE_UPDATE_CHECK_URL="file://$tmp/older.json" "$bin" update >/dev/null
[ ! -e "$log" ] || { echo "a no-op update ran the installer" >&2; exit 1; }

echo '>> daily hint is shown once'
hint_home=$(mktemp -d)
mkdir -p "$hint_home/.raemote"
printf '%s\n' '{"checked_at_unix":1,"latest_version":"9.9.9"}' \
    > "$hint_home/.raemote/update-check.json"

first=$(HOME="$hint_home" RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" \
    "$bin" status 2>&1 || true)
case "$first" in
    *'raemote 9.9.9 is available'*) ;;
    *) echo "daily hint missing: $first" >&2; exit 1 ;;
esac

second=$(HOME="$hint_home" RAEMOTE_UPDATE_CHECK_URL="file://$tmp/newer.json" \
    "$bin" status 2>&1 || true)
case "$second" in
    *'raemote 9.9.9 is available'*)
        echo "daily hint repeated within the same day" >&2
        exit 1
        ;;
esac

echo '>> RAEMOTE_NO_UPDATE_CHECK=1 suppresses the hint'
printf '%s\n' '{"checked_at_unix":1,"latest_version":"9.9.9"}' \
    > "$hint_home/.raemote/update-check.json"
silent=$(HOME="$hint_home" RAEMOTE_NO_UPDATE_CHECK=1 \
    RAEMOTE_UPDATE_CHECK_URL="file://$tmp/nope.json" \
    "$bin" status 2>&1 || true)
case "$silent" in
    *'is available'*) echo "update hint was not suppressed" >&2; exit 1 ;;
esac

echo "update command cases passed"
