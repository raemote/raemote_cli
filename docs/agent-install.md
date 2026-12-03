# Installing Raemote from an AI agent

> Requires Raemote **0.2.0+** (for `pair` and `doctor`). On 0.1.x, use
> `raemote qr` and `raemote status` instead.

Raemote is designed to be installed by an AI agent acting on the user's machine.
Every step is non-interactive and machine-verifiable.

## Contract

- **Non-interactive** — no prompts; every option is a flag.
- **Idempotent** — safe to re-run. Re-installing upgrades the binaries in place
  and preserves the server identity and paired devices.
- **Machine-readable** — `--json` writes a single JSON object to **stdout**;
  human progress goes to **stderr**.
- **Fail-loud** — `install.sh` exits **non-zero** when anything it can verify
  fails. A deferred activation (see `activation` below) finishes after the
  installer exits; its result is in `~/.raemote/update-status.json`.

## Step 1 — install

```sh
curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh \
  | sh -s -- --json
```

stdout:

```json
{"installed":true,"version":"0.5.0","bin_dir":"/home/you/.local/bin","service":true,"running":true,"activation":"complete","node_id":"<hex>","uri":"raemote://bind?node=<hex>&token=<hex>&exp=<unix>"}
```

- `"service":false` → the background service was not installed; run
  `"<bin_dir>/raemote" service install`.
- `"activation"` says how the daemon was restarted:
  - `complete` — the installer restarted it and verified the new version.
  - `deferred` — live sessions (for example the `raemote ssh` session that
    started the installer) are still using the old daemon. The installer
    exits 0 without interrupting them; a detached worker restarts the daemon
    when they disconnect (or after `RAEMOTE_ACTIVATE_GRACE_SECS`, default
    900 s). `"running":true` refers to the **old** daemon in this case;
    `"uri"` is empty because its pairing token will be replaced.
  - `detached` — `--restart-now` was used with live sessions; the restart is
    already happening in the background and the session will drop.
  - `manual` — `--no-service` was used while a daemon was running; restart it
    with `"<bin_dir>/raemote" restart`.
  - `none` — binaries only; no daemon was running.
- If an inline activation fails, the installer **exits non-zero** with
  platform-specific recovery hints. If a deferred activation fails, it rolls
  back automatically; check `~/.raemote/update-status.json` and
  `~/.raemote/update.log` afterwards. A dead daemon can never look like a
  successful update.
- `bin_dir` may not be on `PATH`; call the binary by absolute path.
- With `--no-service` the installer skips the service (and omits `uri`); start
  the daemon with `"<bin_dir>/raemote" start`.

Useful flags: `--no-service`, `--bin-dir DIR`, `--proxy URL`, `--source gitee|github`,
`--tag TAG`, `--restart-now`, `--quiet`.

To upgrade an existing install, prefer the CLI wrapper (when the installed
version already has it; older versions use the one-liner above):

```sh
"<bin_dir>/raemote" update          # or: update --check --json
```

It downloads the official `install.sh`, runs it with the current binary
directory, and preserves the same deferred-restart semantics as the one-liner.
The CLI also checks for a new release automatically at most once a day and
prints a one-line hint to stderr; set `RAEMOTE_NO_UPDATE_CHECK=1` to silence it.
If the binary lives outside `~/.local/bin`, `update` verifies the directory is
writable and asks before proceeding; non-interactive callers must pass
`--no-confirm` (it still refuses an unwritable directory).

## Step 2 — verify

```sh
"<bin_dir>/raemote" doctor --json
```

```json
{"ok":true,"checks":[{"name":"daemon","status":"ok","detail":"running"},{"name":"relay","status":"ok","detail":"reachable via 1.2.3.4:443"}]}
```

- Exit `0` and `"ok": true` → healthy.
- Exit `1` → read each check's `detail` and `hint`; `status` is `ok`/`warn`/`fail`.
- A `"version"` warning means the binaries on disk are newer than
  the running daemon. Apply them now with `"<bin_dir>/raemote" service restart`,
  or wait for the deferred worker to do it when sessions end.

## Step 3 — pair the user's phone

```sh
"<bin_dir>/raemote" pair --json
```

```json
{"uri":"raemote://bind?node=<hex>&token=<hex>&exp=<unix>","expires_at_unix":1789379492}
```

Show the `uri` to the user, or (in a terminal) run `"<bin_dir>/raemote" pair` to
print a scannable QR code. The link is short-lived and can pair more than one
device until it expires.

The user then installs the **Raemote** iOS app, taps **+**, and scans the QR or
pastes the link.

> The `token` is a credential. Show it only to the user who asked, and do not
> write it to shared logs.

## Restrictive networks

If `doctor` reports the relay unreachable, install or configure an outbound
proxy and restart:

```sh
"<bin_dir>/raemote" config set network.proxy http://host:port
"<bin_dir>/raemote" restart
```

## Reversing it

```sh
curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh \
  | sh -s -- --uninstall          # add --purge to also delete ~/.raemote
```

See the [README](../README.md) for the common commands, or `raemote --help`.
