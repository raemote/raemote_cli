<p align="center">
  <img src="https://github.com/raemote/raemote_cli/raw/main/Raemote_ICON.png" width="112" alt="Raemote icon">
</p>

# Raemote

Use the web apps running on your computer — from your phone, laptop, anywhere.

`raemoted` is a small server daemon you run on your own machine. It finds the web UIs
already running there — dashboards, admin panels, dev servers, anything on
`http://localhost` (apps with native clients like Jellyfin or Home Assistant work
too) — and makes them reachable from two clients that ship with it:
the **Raemote iOS app** and **`raemote connect`**, a browser client that serves
the same apps from any computer. No account, no VPN, no port forwarding: the
connection is end-to-end encrypted and goes direct when it can, otherwise
through a public relay.

On the same LAN, `raemoted` advertises its iroh endpoint over Bonjour
(`_irohv1._udp`), so clients can connect directly without waiting for relay or
public DNS discovery. iOS asks for Local Network permission on first use.

Think of this as an encrypted, p2p, zero-config reverse proxy.

<a href="https://testflight.apple.com/join/3AQeWyUR"><img src="https://github.com/raemote/raemote_cli/raw/main/testflight_badge.svg" alt="Available on TestFlight" height="64"></a>

## Install

macOS (Apple Silicon, Intel) or Linux (x86_64, arm64 — a Raspberry Pi works):

```sh
curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh | sh
```

The installer compares the latest release on GitHub and the Gitee mirror and
uses the newer tag (Gitee wins ties), so a lagging mirror never pins an old
version. On networks where GitHub is slow or unreliable, fetch the installer
from Gitee:

```sh
curl -fsSL https://gitee.com/pppkin/raemote_cli/raw/main/install.sh | sh
```

It installs `raemote` and `raemoted` into `~/.local/bin` and starts a background
service. Flags include `--no-service`, `--bin-dir <dir>`, and `--proxy <url>`.
Re-running upgrades in place: the new binaries are written first, and the daemon
switches to them when live sessions end (or immediately with `--restart-now`).
An upgrade started inside `raemote ssh` therefore keeps that session alive. The
previous binaries are kept in `~/.raemote/previous-bin` and restored if the new
daemon fails to start; identity and paired devices are preserved.

While an update is waiting, `raemote status` shows both versions and
`raemote service restart` applies it immediately.

Other installation paths:

- **Homebrew** — `brew install raemote/tap/raemote` once the tap is published;
  the release workflow updates `raemote/homebrew-tap` when
  `HOMEBREW_TAP_TOKEN` is configured (`scripts/homebrew-formula.sh` generates
  the formula).
- **Debian/Ubuntu** — future tagged releases attach
  `raemote_<version>_amd64.deb` and `raemote_<version>_arm64.deb` (the workflow
  runs `scripts/package-deb.sh`; on a Debian/Ubuntu machine you can also run
  that script against a release build now). They install `raemote` and
  `raemoted` into `/usr/bin`; start the daemon with `raemote service install`
  or your own unit.
- **macOS signing** — releases are signed with a Developer ID certificate and
  notarized when the Apple secrets listed in [`RELEASING.md`](RELEASING.md)
  are configured; otherwise binaries are unsigned.

## Update

```sh
raemote update           # check and install the latest release
raemote update --check   # print the current and latest versions
raemote update --check --json
```

`raemote update` downloads the official installer and runs it against the
directory of the running binary. It verifies checksums, uses the same deferred
restart and rollback behavior, and is a no-op when already current. `--tag`
pins a release; `--restart-now` drops live sessions. `--no-confirm` skips the
confirmation required when updating a directory outside `~/.local/bin`.

The CLI prints a one-line update hint to stderr at most once a day; set
`RAEMOTE_NO_UPDATE_CHECK=1` to disable it.

## Pair

```sh
raemote pair                     # pairing link granting every app (QR code too)
raemote pair --ports 3000,8080   # restricted link: only these apps
raemote pair --all               # grant every app, overriding a configured default
raemote pair --ssh               # also grant SSH shell access (full links do by default)
raemote pair --no-ssh            # withhold SSH shell access even for a full link
raemote pair --ttl 3153600000    # long-lived link (seconds)
```

Open the Raemote app, tap **+**, scan the QR code (or paste the link via
**Manual Setup**). The same link pairs a computer instead — or as well (see
[Connect](#connect)). You only do this once per device. Already paired? Any
paired device can introduce another: **server → … → Invite Device…** shows a
one-time code.

## Connect

`raemote connect` is Raemote's browser client — your apps in a desktop
browser, over the same encrypted tunnel as the phone app:

```sh
raemote connect '<link from raemote pair>'   # pair this machine, open the web UI
raemote connect                              # reopen the last server
raemote connect mymachine_1                  # nickname or unique node-id prefix
```

It serves the app list at `https://apps-<node8>.r.pulsealkaid.com:7788`
(`--port <n>` moves it, `--no-open` skips the browser), and every app then
opens on **its own** HTTPS origin
`https://<app-slug>-<node8>.r.pulsealkaid.com:<port>` (7790+) — a real,
publicly trusted origin per app, so relative URLs, cookies, Passkeys and
logins behave exactly as they do on the server. The hostname namespace only
resolves to loopback (`*.r.pulsealkaid.com` → `127.0.0.1` / `::1`); `connect`
caches the shared wildcard certificate in `~/.raemote/origin/` and refreshes
it from the published bundle. Requests stream end to end: bodies, server-sent
events and WebSockets pass through untouched. It runs on the server machine or
any other computer.

The paired computer shows up in `raemote devices list` like any phone — give it
a name, restrict it with `--ports`, revoke it when you're done.

`connect` remembers every server it reaches (and the server's advertised name)
in `~/.raemote/connector.json`. `raemote ssh` records the same history, so you
can use a short nickname or any unique node-id prefix instead of the full
64-character id:

```sh
raemote servers list                  # remembered servers, most recent first
raemote servers rename 23f2 mymachine_1
raemote connect mymachine_1
```

An exact nickname wins; otherwise a prefix is accepted only when it matches one
server. A server's advertised name (for example `Living Room Mac`) works as a
nickname too until you set an explicit one.

## SSH

Raemote can forward SSH over the same encrypted iroh tunnel (no port forwarding
on your router, no separate tunnel tool). On the server, with an `sshd`
listening on loopback:

```sh
raemote config set sshd.enabled true
raemote config set sshd.port 22      # optional; default 22
raemote reload
```

Then, from a computer that is already paired with that server:

```sh
raemote ssh '<server-node-id>'       # username defaults to $USER
raemote ssh 'leo@<server-node-id>'
raemote ssh 'leo@mymachine_1'        # same nickname/prefix history as connect
```

This starts your system's `ssh` client against a temporary loopback port, so
password prompts, SSH keys, ssh-agent and host handling all behave as usual —
only the network hop is different. Pair this machine first with
`raemote connect '<link from raemote pair>'`. The paired iOS app also has an
**SSH Shell** button and an **SSH Public Key** screen. On first use you pick the
key type: ML-DSA-44 + Ed25519 is listed first and recommended (not creatable
yet), followed by ECDSA P-256, Ed25519, and ECDSA P-384; a classic key requires
confirmation. Export the public half to the target account's
`~/.ssh/authorized_keys`; the app uses it first and keeps password login as a
fallback.

If a tunnel drops mid-session, a full-screen app cannot restore the terminal
modes it enabled, leaving mouse/paste escape sequences at the prompt.
`raemote ssh` resets them when its `ssh` child exits non-zero.

A fresh tunnel always starts on a relay and only upgrades to a direct path about
a second later, so `raemote ssh` says which path the session starts on:

```text
raemote: SSH over 192.168.3.219:34875 (11 ms)
raemote: SSH over relay https://aps1-1.relay.n0.iroh.link./ (1200 ms)
```

A relay line means every keystroke pays a relay round trip, and that relay may
be on another continent; the path usually upgrades on its own within a second or
two. `docs/troubleshooting.md` covers what to check when it does not.

For file transfer, use the same tunnel as an OpenSSH `ProxyCommand`:

```sh
# local -> remote
scp -o ProxyCommand="raemote ssh --proxy <server-node-id>" \
    -o NoHostAuthenticationForLocalhost=yes \
    ./file.txt alice@127.0.0.1:/home/alice/

# remote -> local
scp -o ProxyCommand="raemote ssh --proxy <server-node-id>" \
    -o NoHostAuthenticationForLocalhost=yes \
    alice@127.0.0.1:/home/alice/file.txt ./
```

`raemote ssh --proxy` speaks SSH on stdin/stdout; it does not launch the system
`ssh` client. `sftp` and `rsync -e "ssh -o ProxyCommand=..."` work the same way.
The server needs no change: `raemoted` already carries raw SSH bytes.

To make a server a normal SSH host alias — so `git clone`, `scp`, `sftp`,
`rsync` and plain `ssh` need no `ProxyCommand` flag — add a managed
`~/.ssh/config` entry:

```sh
raemote ssh-config add alice@mymachine_1     # alias defaults to the nickname
raemote ssh-config add <node-id> --alias box # or pick the host name
raemote ssh-config list
raemote ssh-config remove box

git clone machine_1:/home/alice/repo         # works like any SSH host
```

The entry is one delimited block (`# >>> raemote: <alias> >>>` … `# <<<
raemote: <alias> <<<`) containing `Host`, an optional `User`, and
`ProxyCommand raemote ssh --proxy <node-id>`; the rest of `~/.ssh/config` is
kept byte-for-byte, updates are idempotent, and a symlinked config stays a
symlink. If another `Host <alias>` already exists outside the managed block,
the command refuses and asks for `--alias`. For a two-way git remote, point it
at a bare repo (`git init --bare` or `git clone --bare`).

SSH is opt-in per device: a restricted link withholds SSH by default, a
full-access link inherits it (SSH is on at the server with `sshd.enabled`),
and `--ssh` / `--no-ssh` override either default. Change an existing device with
`raemote devices access <node-id> --ssh` or `--no-ssh`. Invitations are also
opt-in: the invite sheet has an **Allow SSH terminal** switch (off by default),
a narrowed invitation never carries SSH unless the inviter explicitly includes
it, and no invitation can grant more SSH access than the inviter has.

If iOS key login is rejected while `raemote ssh` works, check
`AuthenticationMethods`: a comma means all methods are required
(`publickey,password`), while a space means any one (`publickey password`).
The iOS app offers a key or a password, not both, so use key-only for
passwordless servers.

## Push notifications

Push is opt-in and currently targets paired **iOS** devices. `raemoted`
encrypts the title, body, and tap target with the phone's per-device AES-256-GCM
key and signs every request to the push relay; the relay sees routing metadata
and ciphertext, never the content. The public relay lives in
[`raemote_push_relay`](https://github.com/raemote/raemote_push_relay) and can be
self-hosted; it is not required to build or run `raemote_cli`.

**With the hosted service (the official iOS app).** Open a paired server in the
app, choose **Notifications**, and turn it on. The app creates an invisible
Raemote account (synced across the same Apple ID's iPhone/iPad via iCloud
Keychain when available), obtains a server-scoped credential from the
entitlement service, installs it into `raemoted` over the authenticated iroh
channel, and registers the phone's APNs token. No server configuration is
needed. Several Raemote accounts can enable notifications on the same server:
`raemoted` stores one credential per account in `~/.raemote/push/credentials.json`
(0600) and uses the credential of the account that enrolled each phone, so
own devices share a plan while family members keep their own accounts and
quotas.

**With a self-hosted relay.** Start the public relay or its mock mode from its
README and issue a server credential through the relay's admin API. The relay
URL, server id, and token are runtime material, never `config.toml` values:
install them for the paired phone(s) that should use that credential. The token
is read from stdin:

```sh
raemote config set push.allow_insecure_loopback true   # only for http://127.0.0.1
printf '%s' '<server-token>' | raemote push install \
  --relay-url http://127.0.0.1:8787 \
  --server-id 00000000-0000-4000-8000-000000000002 \
  --device <phone-node-id|name>
```

`push install` stores the credential in `~/.raemote/push/credentials.json`
(mode 0600), enables `push.enabled`, and asks a running daemon to reload. Repeat
`--device` to map several paired phones to the same credential. A credential
installed from the iOS app goes through the same store; a phone that later
enables Notifications replaces its own mapping.


The app's relay and entitlement URLs are build-time settings
(`RAEMOTE_PUSH_RELAY_URL`, `RAEMOTE_ENTITLEMENT_URL` in `Shared.xcconfig`):
Debug and TestFlight builds point at the sandbox pair, the App Store Release
build at production. App Review uses the production build with a temporary
server-side Sandbox acceptance window. A self-hosted iOS build overrides them
in `Local.xcconfig`. `raemote_cli` itself never hard-codes a hosted URL —
`raemoted` uses whatever credential/relay URL the app installs over iroh or you
install with `raemote push install`; `config.toml` only records
`push.enabled` and transport settings such as `push.allow_insecure_loopback`.

Send a notification:

```sh
raemote notify "<phone-node-id|name>" --title "Build finished" --content "All green"
raemote notify "<phone-node-id|name>" --title "Terminal" --content "Session ready" --ssh
raemote notify "<phone-node-id|name>" --title "Preview" --content "Open the app" \
  --app my-app --path /dashboard
```

`--dry-run` validates and encrypts without contacting the relay. `--id`
reuses a message id after a failed attempt. `--private` hides the preview on
the lock screen. `--ttl` and `--collapse` tune APNs delivery; `--ssh --user`
and `--app --path` choose the tap destination. `--all` fans a notification out
to every authorized, push-registered device (each device consumes one quota
unit).

### Scripted notifications and built-in alerts

Enable the daemon-local webhook (loopback only by default; `--lan` explicitly
binds `0.0.0.0:7789`):

```sh
raemote webhook enable                 # generates a 256-bit bearer token
raemote webhook status                 # URL, bind, listener state; never prints token
raemote webhook token                  # print the token only on request
curl -H "Authorization: Bearer $(raemote webhook token)" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Backup done","content":"Nightly backup finished"}' \
  http://127.0.0.1:7789/v1/notify
```

The body is `{title, content, private?, collapse?, device?, app?, path?, ssh?,
user?, ttl_secs?}`; omit `device` to fan out to all push-registered devices.
Requests without a valid bearer token get `401`; invalid bodies get `400`; no
push devices gives `409`; all-device delivery failure gives `502`. The listener
has a 15-second read timeout, a 16 KiB body limit, and a 30-requests/minute
rate limit. Run it behind loopback or a private network: the bearer
token travels in plaintext HTTP on a LAN unless you put it behind TLS.

Home Assistant (`rest_command` + automation):

```yaml
rest_command:
  raemote_notify:
    url: http://127.0.0.1:7789/v1/notify
    method: POST
    headers:
      Authorization: !secret raemote_webhook_token
      Content-Type: application/json
    payload: '{"title":"{{ title }}","content":"{{ message }}"}'

automation:
  - alias: Backup done → phone
    trigger:
      - platform: state
        entity_id: sensor.backup_status
        to: success
    action:
      - service: rest_command.raemote_notify
        data:
          title: Backup finished
          message: Nightly backup completed
```

For a systemd timer, call the same curl from `ExecStart` (or use
`raemote notify --all` for no HTTP surface).

Built-in daemon alerts (`~/.raemote/alerts-state.json` deduplicates them):

```sh
raemote alerts deadline add "Backup" --date 2027-01-01
raemote alerts deadline list
raemote alerts deadline remove "Backup"
raemote alerts status                 # configured thresholds + last state
```

Alerts fire when push is enabled: a new Raemote release is announced once per
version; disk usage at or above `alerts.disk_percent` (default 90%, checked on
`alerts.disk_path` or the raemote data directory) alerts once per crossing/day
and resets 5% below the threshold; deadlines remind 7 days before, on the day,
and once when overdue. Disable the background checks with
`raemote config set alerts.enabled false`.

`raemote status` shows the cached plan snapshot from the relay, its daily push
limit, and the last refresh error. The relay enforces quota on every request;
the local snapshot is diagnostic only, and the app shows the current account's
limits and quota. Limits are data, not hard-coded: the relay serves them from
its plan policy (`raemote_push_relay/worker/src/plan-policy.json`);
self-hosted operators set plans through the relay's admin API.

Push is separate from SSH and app access: core tunnelling, SSH, and encryption
stay free.

## Commands

```sh
raemote status                        # running? how many apps found?
raemote discover                      # rescan now (also runs every 30s)
raemote connect [<uri|node-id|nickname|prefix>]  # browse apps in a local web UI
raemote ssh [--proxy] [user@]<node-id|nickname|prefix>  # --proxy for scp/sftp
raemote ssh-config add [user@]<id|nickname|prefix> [--alias NAME]  # ~/.ssh/config
raemote ssh-config list | remove <alias>
raemote servers list                  # remembered servers for connect/ssh
raemote servers rename <id|prefix> <nickname>
raemote apps list                     # what was found, plus manual/exposed entries
raemote apps add <name> <port>        # pin an app discovery missed
raemote apps hide <name|host:port>    # hide a false positive (unhide restores it)
raemote expose <port|url> [--name N] [--insecure] [--ttl SECS] [--persist]
raemote unexpose <name>               # remove a runtime exposed app
raemote devices list                  # paired devices (with each one's access)
raemote devices rename <node-id> "Leo's iPhone"
raemote devices revoke <node-id>      # cut a device off
raemote devices access <node-id> --ports 3000,8080   # restrict to these apps
raemote devices access <node-id> --all               # restore full access
raemote notify <device> --title "Hello" --content "world"  # iOS push (opt-in)
raemote notify --all --title "Hello" --content "world"     # every push device
raemote webhook enable | disable | status | token          # scripted push intake
raemote alerts deadline add <name> --date YYYY-MM-DD       # built-in reminders
raemote alerts deadline list | remove <name> | status
raemote config set name "Living Room Mac mini"
raemote doctor                        # health check — start here when something's off
raemote logs -n 50                    # recent activity (--follow to stream)
raemote stop | start | restart
```

## Notes

- **Discovery** is automatic and temporary; `raemote apps add` entries are
  permanent. The daemon lists loopback/wildcard listeners and probes each new
  port over HTTP, falling back to HTTPS (local certificates are accepted for
  discovered listeners). An app must answer `GET /` like a web page — `raemote
  discover --verbose` lists every listener that was skipped and why.
- **Apps behind a reverse proxy or on another port:** use `raemote expose
  https://wiki.internal:443 --name wiki` (the URL host is sent as `Host` and
  TLS SNI, while the connection still goes to loopback; public certificates are
  verified, or pass `--insecure` for a local/self-signed one). Runtime entries
  last until the daemon restarts; add `--ttl <secs>` to expire sooner or
  `--persist` to write `[[apps]]` (with an optional `url` and `insecure`) to
  config. `raemote unexpose <name>` removes a runtime entry.
- **Per-device access**: by default a paired device reaches every app. Mint a
  restricted link with `raemote pair --ports 3000,8080`, or change a paired
  device with `raemote devices access <node-id> --ports …` (`--all` restores
  full access). Restricted devices only see their allowlist and get `403`
  elsewhere. An **Invite Device…** link can only grant a subset of the
  inviter's access. To make restriction the default for new links, set
  `bind.allow_ports = [3000, 8080]`; a per-link `--ports`/`--all` overrides it.
- **SSH forwarding**: off by default; enable with `raemote config set sshd.enabled true`
  and `raemote reload`. It reaches `127.0.0.1:<sshd.port>`. Each device has its
  own SSH grant (independent of app ports): `raemote pair --ports …` withholds
  SSH unless you add `--ssh`; `raemote devices access <node-id> --ssh` /
  `--no-ssh` changes it later.
- **Long-lived pairing link**: pin a token in `~/.raemote/config.toml`
  (`[bind]` → `token = "…64 hex…"`, `token_ttl_secs = 3153600000`) or set
  `RAEMOTE_BIND_TOKEN`, then `raemote pair`. That link is a secret — anyone
  holding it can pair. Use `raemote pair --ttl <secs>` to mint a long-lived
  link without editing config.
- **Webhook and alerts**: `raemote webhook enable` stores a bearer token in
  `config.toml` (0600, redacted from `config show`/`config get`) and restarts a
  running daemon so the local listener comes up. `raemote webhook token` is the
  only command that prints it. Built-in alerts run inside the daemon every 15
  minutes when push is enabled; deadline dates are validated when added, and
  corrupt alert state resets safely instead of repeating every check.
- **Relay security**: the server requires iroh relay protocol v3 by default. A
  custom `network.relay_url` must run iroh-relay 1.6.0+ with `relay_urls`
  configured. For an older private relay only, set
  `network.min_relay_protocol_version v2` and restart (weaker replay/downgrade
  protection).
- **Uninstall**: re-run the installer with `--uninstall` (add `--purge` to also
  delete `~/.raemote`, including this server's identity).

## Documentation

[How it works](https://github.com/raemote/raemote_cli/blob/main/docs/how-it-works.md) · [Troubleshooting](https://github.com/raemote/raemote_cli/blob/main/docs/troubleshooting.md) ·
[Threat model](https://github.com/raemote/raemote_cli/blob/main/docs/threat-model.md) · [Security](https://github.com/raemote/raemote_cli/blob/main/SECURITY.md) ·
[Privacy](https://github.com/raemote/raemote_cli/blob/main/PRIVACY.md) · [Acceptable use](https://github.com/raemote/raemote_cli/blob/main/docs/acceptable-use.md) ·
[AI-agent install](https://github.com/raemote/raemote_cli/blob/main/docs/agent-install.md) · [Releasing](https://github.com/raemote/raemote_cli/blob/main/RELEASING.md)

GitHub: <https://github.com/raemote/raemote_cli> — Gitee mirror:
<https://gitee.com/pppkin/raemote_cli>

iOS app: <https://github.com/raemote/raemote_connector_ios> — Gitee mirror:
<https://gitee.com/pppkin/raemote_connector_ios>

Browser client (`raemote connect`): see [Connect](#connect) above — it lives in
this repo and crate.

## License

AGPL-3.0-or-later — see [LICENSE](https://github.com/raemote/raemote_cli/blob/main/LICENSE).
