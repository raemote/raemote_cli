# Installing Raemote from an AI agent

> Requires Raemote **0.2.0+** (for `pair` and `doctor`). On 0.1.x, use
> `raemote qr` and `raemote status` instead.

Every step is non-interactive and machine-verifiable.

## Contract

- **Non-interactive** — every option is a flag.
- **Idempotent** — re-running upgrades in place and preserves identity and
  paired devices.
- **Machine-readable** — `--json` writes one JSON object to stdout; progress
  goes to stderr.
- **Fail-loud** — `install.sh` exits non-zero when verification fails. Deferred
  activation results are written to `~/.raemote/update-status.json`.

## Step 1 — install

```sh
curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh \
  | sh -s -- --json
```

stdout:

```json
{"installed":true,"version":"0.5.0","bin_dir":"/home/you/.local/bin","service":true,"running":true,"activation":"complete","node_id":"<hex>","uri":"raemote://bind?node=<hex>&token=<hex>&exp=<unix>"}
```

- `"service":false` → install the service with `"<bin_dir>/raemote" service install`.
- `"activation"` describes the daemon restart:
  - `complete` — restarted and verified.
  - `deferred` — live sessions kept the old daemon running. A detached worker
    restarts it when sessions end (or after `RAEMOTE_ACTIVATE_GRACE_SECS`,
    default 900 s). `"running":true` refers to the old daemon; `"uri"` is empty
    because its pairing token will be replaced.
  - `detached` — `--restart-now` with live sessions; the session will drop.
  - `manual` — `--no-service` while a daemon was running; run `"<bin_dir>/raemote" restart`.
  - `none` — binaries only; no daemon was running.
- A deferred activation that fails rolls back automatically; check
  `~/.raemote/update-status.json` and `~/.raemote/update.log`.
- `bin_dir` may not be on `PATH`; call binaries by absolute path.
- With `--no-service`, start the daemon with `"<bin_dir>/raemote" start`.

Flags: `--no-service`, `--bin-dir DIR`, `--proxy URL`, `--source gitee|github`,
`--tag TAG`, `--restart-now`, `--quiet`.

To upgrade an existing install (when the CLI already has `update`):

```sh
"<bin_dir>/raemote" update          # or: update --check --json
```

`update` runs the official installer against the current binary directory and
keeps the same deferred-restart behavior. The CLI prints a one-line update hint
to stderr at most once a day; set `RAEMOTE_NO_UPDATE_CHECK=1` to silence it.
Outside `~/.local/bin`, `update` checks write access and asks before updating;
non-interactive callers must pass `--no-confirm`.

## Step 2 — verify

```sh
"<bin_dir>/raemote" doctor --json
```

```json
{"ok":true,"checks":[{"name":"daemon","status":"ok","detail":"running"},{"name":"relay","status":"ok","detail":"reachable via 1.2.3.4:443"}]}
```

- Exit `0` and `"ok": true` → healthy.
- Exit `1` → read each check's `detail` and `hint`; `status` is `ok`/`warn`/`fail`.
- A `"version"` warning means binaries on disk are newer than the running
  daemon. Apply with `"<bin_dir>/raemote" service restart`, or wait for the
  deferred worker.

## Step 3 — pair the user's phone

```sh
"<bin_dir>/raemote" pair --json
```

```json
{"uri":"raemote://bind?node=<hex>&token=<hex>&exp=<unix>","expires_at_unix":1789379492}
```

Show the `uri` to the user, or run `"<bin_dir>/raemote" pair` in a terminal for
a QR code. The link is short-lived and can pair more than one device until it
expires.

The user installs the **Raemote** iOS app, taps **+**, and scans the QR or
pastes the link.

> The `token` is a credential. Show it only to the user who asked, and do not
> write it to shared logs.

## Restrictive networks

If `doctor` reports the relay unreachable:

```sh
"<bin_dir>/raemote" config set network.proxy http://host:port
"<bin_dir>/raemote" restart
```

## Reversing it

```sh
curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh \
  | sh -s -- --uninstall          # add --purge to also delete ~/.raemote
```

See the [README](../README.md) for common commands, or `raemote --help`.
