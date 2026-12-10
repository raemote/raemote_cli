<p align="center">
  <img src="https://github.com/raemote/raemote_cli/raw/main/Raemote_ICON.png" width="112" alt="Raemote icon">
</p>

# Raemote

Use the web apps running on your computer — from your phone, laptop, anywhere.

`raemoted` is a small server daemon you run on your own machine. It finds the web apps
already running there (Jellyfin, Home Assistant, a dev server — anything on
`http://localhost`) and makes them reachable from two clients that ship with it:
the **Raemote iOS app** and **`raemote connect`**, a browser client that serves
the same apps from any computer. No account, no VPN, no port forwarding: the
connection is end-to-end encrypted and goes direct when it can, otherwise
through a public relay.

On the same LAN, raemoted publishes its iroh endpoint through iroh's mDNS
local-address lookup (_irohv1._udp). Clients then have a direct path from the
first dial instead of waiting for relay or public DNS discovery — useful when
the internet path is slow or blocked. The iOS app consumes the same Bonjour
records through the system resolver, so iOS asks for Local Network permission
the first time it opens a paired server.

Think of this as an encrypted, p2p connected and super easy to setup reverse proxy.

<a href="https://testflight.apple.com/join/3AQeWyUR"><img src="https://github.com/raemote/raemote_cli/raw/main/testflight_badge.svg" alt="Available on TestFlight" height="64"></a>

## Install

macOS (Apple Silicon, Intel) or Linux (x86_64, arm64 — a Raspberry Pi works):

```sh
curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh | sh
```

On networks where GitHub is slow or unreliable, use the Gitee mirror (the
installer then prefers the Gitee release):

```sh
curl -fsSL https://gitee.com/pppkin/raemote_cli/raw/main/install.sh | sh
```

It installs `raemote` and `raemoted` into `~/.local/bin` and starts a background service.
Prefer to read it first? Download `install.sh`, then `sh install.sh`. Flags
include `--no-service`, `--bin-dir <dir>` and `--proxy <url>`.
Re-running it upgrades in place. The new binaries are written first; the
running daemon keeps serving until no device is connected, then restarts onto
them. An upgrade started from a `raemote ssh` session therefore does not cut
that session in half: the installer returns immediately, and the daemon switches
versions when you log out (or after `RAEMOTE_ACTIVATE_GRACE_SECS`, default
900 s). `--restart-now` restarts immediately instead. The previous binaries
are kept in `~/.raemote/previous-bin` and restored automatically if the new
daemon fails to start. Identity and paired devices are preserved.

While an update is waiting to activate, `raemote status` shows the running and
installed versions. `raemote service restart` applies it immediately; check
`~/.raemote/update.log` if a deferred upgrade does not complete.

## Update

```sh
raemote update           # check and install the latest release
raemote update --check   # print the current and latest versions
raemote update --check --json
```

`raemote update` fetches the official installer, runs it against the directory
containing the running `raemote`, and otherwise behaves exactly like the
one-liner (checksum verification, deferred restart, rollback on failure). It
is a no-op when the installed version is already latest; pass `--tag` to pin a
specific release or `--restart-now` to drop live sessions immediately.

If the running binary is **not** in the installer's default `~/.local/bin`,
`raemote update` first checks that the directory is writable, then asks before
updating it. `--no-confirm` skips the question for scripting; a non-interactive
shell without that flag refuses rather than guessing.

The CLI checks for a new release automatically at most once a day. The notice
goes to stderr, so `--json` output stays clean. Set
`RAEMOTE_NO_UPDATE_CHECK=1` to disable it (the installer sets this for its own
internal calls).

## Pair

```sh
raemote pair                     # pairing link granting every app (QR code too)
raemote pair --ports 3000,8080   # restricted link: only these apps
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

It serves the app list at `http://127.0.0.1:7788` (`--port <n>` moves it,
`--no-open` skips the browser), and every app then opens on **its own**
`127.0.0.1` port (7790+) — so relative URLs, cookies and logins behave exactly
as they do on the server. Requests stream end to end: bodies, server-sent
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
on your router, no separate `pigeons` tool). On the server, with an `sshd`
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
`raemote connect '<link from raemote pair>'`. The paired iOS app shows a
dedicated **SSH Shell** button on the server screen too. Its **SSH Public Key**
screen generates a Secure Enclave-backed ECDSA P-256 key and exports the
OpenSSH public half; add that line to the target account's
`~/.ssh/authorized_keys` using an existing shell or console. The app then uses
the key for SSH and keeps password login as a fallback.

If the tunnel drops mid-session, the full-screen app inside it cannot switch off
the terminal modes it enabled, which is why a dead SSH session often leaves a
prompt that turns mouse movement into text. `raemote ssh` resets those modes
when its `ssh` client exits abnormally, so the prompt keeps working.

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

SSH is opt-in and all-or-nothing: every paired device can reach `sshd`, and
per-app port allowlists do **not** restrict it. Only enable it for servers whose
paired devices you trust with a shell.

If the iOS app's key login is rejected while `raemote ssh` works, check
`AuthenticationMethods`: a **comma means all** methods are required
(`publickey,password`), while a **space means any one** (`publickey
password`). The iOS app can offer a key or a password, not both at once, so
use key-only authentication for passwordless servers.

## Push notifications

Push is **opt-in** and currently supports a paired **iOS** client only. The
server encrypts the title, body, and tap target with the phone's per-pairing
AES-256-GCM key before sending anything. The relay sees routing metadata and
ciphertext, never the notification content; APNs carries the same ciphertext to
the phone, and the iOS Notification Service Extension decrypts it locally.

The public push relay lives in
[`raemote_push_relay`](https://github.com/raemote/raemote_push_relay). It is the
self-hosting entry point and is not required to build or run `raemote_cli`.
The hosted entitlement service (App Store verification, plans, refunds) is
private and is not needed by a self-hoster.

1. Clone the public relay repository and start it locally (no Apple
   account needed for the mock path):

   ```sh
   git clone https://github.com/raemote/raemote_push_relay.git
   cd raemote_push_relay
   cargo run -p raemote-push-relay -- \
     --listen 127.0.0.1:8787 \
     --database ./dev.sqlite \
     --mock-apns ./dev-apns.jsonl \
     --apns-topic top.raemote.connector \
     --admin-token dev-admin-token-at-least-16 \
     --dev-server-node <server-node-id> \
     --dev-server-token dev-token-at-least-16
   ```

2. Point `raemoted` at it, then reload:

   ```sh
   raemote config set push.relay_url http://127.0.0.1:8787
   raemote config set push.server_token dev-token-at-least-16
   raemote config set push.server_id 00000000-0000-4000-8000-000000000002
   raemote config set push.allow_insecure_loopback true
   raemote config set push.enabled true
   raemote reload
   ```

3. Register the phone through the app, then send:

   ```sh
   raemote notify "<phone-node-id|name>" --title "Build finished" --content "All green"
   raemote notify "<phone-node-id|name>" --title "Terminal" --content "Session ready" --ssh
   raemote notify "<phone-node-id|name>" --title "Preview" --content "Open the app" \
     --app my-app --path /dashboard
   ```

   `--dry-run` encrypts and validates without contacting the relay. `--id` reuses
   a message id after a failed attempt so a retry cannot double-send. `--private`
   hides the preview on the lock screen.

`raemote status` shows the cached plan (`free` or `premium`), the effective
daily push limit, and the last entitlement-refresh error. The relay remains the
source of truth and enforces quota on every request; the local cache is only for
diagnostics. The relay operator/development guide is in
[`raemote_push_relay/crates/raemote-push-relay/README.md`](https://github.com/raemote/raemote_push_relay/tree/main/crates/raemote-push-relay).

In the hosted self-serve iOS flow, the phone does not need to reach the relay
directly to enroll the server. It asks the paired daemon for a node-possession
proof (`POST /_hub/push/enroll`), sends that proof plus the invisible account
verifier to the private entitlement service for a server-scoped token, and
installs the token back over iroh (`PUT /_hub/push/credential`). The daemon then
owns the token in `config.toml`; the token is scoped to one account and one
node, and cannot purchase, manage the
account, or issue another server credential.

Push is deliberately separate from SSH and web-app access. Core SSH, app
tunnelling, and encryption stay free; the paid plan in v1 is only a larger push
quota and more registered devices/servers.

## Commands

```sh
raemote status                        # running? how many apps found?
raemote discover                      # rescan now (also runs every 30s)
raemote connect [<uri|node-id>]       # browse this server's apps in a local web UI
raemote ssh [--proxy] [user@]<node-id|nickname|prefix>  # --proxy for scp/sftp
raemote servers list                  # remembered servers for connect/ssh
raemote servers rename <id|prefix> <nickname>
raemote apps list                     # what was found, plus manual entries
raemote apps add <name> <port>        # pin an app discovery missed
raemote apps hide <name|host:port>    # hide a false positive (unhide restores it)
raemote devices list                  # paired devices (with each one's access)
raemote devices rename <node-id> "Leo's iPhone"
raemote devices revoke <node-id>      # cut a device off
raemote devices access <node-id> --ports 3000,8080   # restrict to these apps
raemote devices access <node-id> --all               # restore full access
raemote notify <device> --title "Hello" --content "world"  # iOS push (opt-in)
raemote config set name "Living Room Mac mini"
raemote doctor                        # health check — start here when something's off
raemote logs -n 50                    # recent activity (--follow to stream)
raemote stop | start | restart
```

## Notes

- **Discovery** is automatic and temporary; `raemote apps add` entries are
  permanent. An app must answer `GET /` like a web page — `raemote discover
  --verbose` lists every listener that was skipped and why.
- **Per-device access**: by default a paired device reaches every app. Mint a
  restricted pairing link with `raemote pair --ports 3000,8080`, or narrow an
  already-paired device with `raemote devices access <node-id> --ports …`
  (`--all` restores full access). Restricted devices only *see* the apps in
  their allowlist, and any attempt to open another returns `403`. A paired
  device's **Invite Device…** link can only ever grant a subset of what that
  device already has — it can never widen access, so sharing on to a friend
  stays within your original grant. To make restriction the default for every
  link this server mints, set `bind.allow_ports = [3000, 8080]` in config
  (`raemote config set bind.allow_ports 3000,8080` works too); a per-link
  `raemote pair --ports`/`--all` overrides it, and setting it alongside a
  pinned `token` keeps that link's restriction across restarts.
- **SSH forwarding**: off by default; enable with `raemote config set sshd.enabled true`
  and `raemote reload`. It reaches `127.0.0.1:<sshd.port>` on the server from
  any paired device. SSH deliberately ignores per-device app port scopes — see
  [SSH](#ssh) above.
- **Long-lived pairing link**: pin a token in `~/.raemote/config.toml`
  (`[bind]` → `token = "…64 hex…"`, `token_ttl_secs = 3153600000`) or set
  `RAEMOTE_BIND_TOKEN`, then `raemote pair`. That link is a secret — anyone
  holding it can pair. Use `raemote pair --ttl <secs>` to mint a long-lived
  link without editing config.
- **Relay security**: the server requires **iroh relay protocol v3** by default,
  which binds the relay handshake to its URL and blocks cross-relay replay. A
  custom `network.relay_url` must run iroh-relay 1.6.0 or newer with
  `relay_urls` configured. Only as a temporary compatibility measure for an
  older private relay, lower it with
  `raemote config set network.min_relay_protocol_version v2` and restart.
  (`v2` keeps the old replay/downgrade exposure; the default remains `v3`.)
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
