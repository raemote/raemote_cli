# Troubleshooting

Start here — it checks the common causes and tells you what to do:

```sh
raemote doctor
```

Every check prints `ok`, `warn`, or `FAIL` with a hint. Add `--json` for scripts
and `--verbose` for relays and sockets.

If you need to go further, the daemon keeps a log:

```sh
raemote logs -n 50      # recent activity
raemote logs --follow   # stream it live
```

## The phone can't connect

1. On the computer: `raemote status` — is the daemon running with the expected
   paired/connected counts? If not, `raemote start`.
2. In the app: background and reopen it, or tap the refresh/reconnect control.
3. Make sure the phone has internet. The computer must be awake and online.
4. If `doctor` says the relay is unreachable, see *Restrictive networks* below.
5. If the app says it is not authorized, your device may have been revoked —
   pair again with `raemote pair`.

## Check the app directly, without raemote

When the tunnel is the suspect, take it out of the picture. `scripts/lan-http-scan.py`
(from the repository — Python 3, no dependencies, not part of the release
tarballs) scans the network this machine is on, asks every open port for `/`, and
prints what answered:

```sh
scripts/lan-http-scan.py                       # every LAN + common web ports
scripts/lan-http-scan.py --cidr 192.168.1.0/24 --ports 80,8080,3000-3010
scripts/lan-http-scan.py --all                 # also open ports that aren't HTTP
scripts/lan-http-scan.py --json | jq -r '.http[].url'
scripts/lan-http-scan.py --explain 192.168.1.20:3000   # one target, port by port
scripts/lan-http-scan.py --all-ports           # every port 1-65535, not just common ones
```

The default list is 30 common web/dev ports. `--all-ports` probes 1–65535: it
first narrows the network to live hosts (probe plus neighbour table), then
sweeps at 1024 parallel connects — roughly 30 s per live host. `--all` also
shows open ports that answered nothing HTTP.

A service that opens in a browser but is missed is usually on a sleeping Wi-Fi
host where the first packet takes hundreds of milliseconds. The scan retries
timed-out ports on awake hosts with a 3× deadline; `--timeout 1 --retries 2`
goes further. `--explain <ip>:<port>` reports `refused`, `timed out`, or
`unreachable`, plus neighbour-table membership.

Open one of the printed URLs **on the device that can't connect**:

- it loads → the app and the network are fine, and the problem is the tunnel:
  `raemote status`, `raemote doctor`, and the app's Connection Logs;
- nothing on the list → the app either isn't running or is bound to `127.0.0.1`,
  which a scan from another machine cannot see (by design). Check on the machine
  itself: `raemote discover --verbose` lists every local listener and why it was
  skipped, and `curl -I http://127.0.0.1:<port>` talks to it directly.

Only private ranges are scanned by default, and the only traffic is a TCP connect
plus one `GET /` per open port. On macOS 15+ your terminal needs *System Settings
→ Privacy & Security → Local Network*, or every host looks dead.

## It worked before and now nothing connects

The daemon heals its own network endpoint. `raemote status` shows `relay state`
and `<n> rebuild(s), last <reason> at <when>`; `raemote doctor` repeats the
checks.

If the log repeats

```
WARN iroh::socket::transports::relay: dropping message for relay actor, channel is full
```

every 20–25 seconds, the relay task wedged. The watchdog rebuilds the endpoint
(same pairing and devices) after a few warnings or 15 minutes without a relay.
It waits for connected devices to leave first; reconnecting devices reach the
new endpoint automatically.

If rebuilds keep climbing, check the network and `raemote doctor`'s relay probe
under *Restrictive networks* below.

## No apps appear

- The app must answer an HTTP request at `/` like a web page. If it only serves
  an API or a non-HTTP protocol, it won't be listed.
- Confirm it is reachable on the computer: open `http://127.0.0.1:<port>` there.
- Run `raemote discover`, then `raemote apps list`.
- Ask why: `raemote discover --verbose` lists every listening socket that was
  *not* exposed and the reason (denylisted port or process, a specific-address
  bind, a page with no title, unreachable, …). That answers most cases at once.
- Listeners raemote can't map to a process are still discovered via the
  kernel socket table (for example a root-owned `nginx` or a container
  port-forward). Their name comes from the page title. Set
  `discovery.include_unattributed = false` to ignore them.
- A bind to a *specific* address (e.g. `listen 192.168.1.5:8080`) is ignored
  while `discovery.loopback_only` is on (the default). Bind `0.0.0.0`/loopback
  instead, or turn it off: `raemote config set discovery.loopback_only false`.
- On macOS, only apps owned by your user are visible (system services stay
  private). Docker-published apps are user-owned and *are* visible.
- Still missing? Add it by hand: `raemote apps add myserver 8080`.

## Something is listed that isn't a web app

Local proxies (for example xray/sing-box) are excluded automatically. If
something else slips through:

```sh
raemote apps hide 127.0.0.1:10808     # or: raemote apps hide <name>
raemote apps unhide 127.0.0.1:10808
```

## The pairing link stopped working

Pairing links are intentionally short-lived. Mint a new one:

```sh
raemote pair
```

If you want a link that stays valid across restarts, see the long-lived pairing
note in the [README](../README.md) (pin `[bind] token` in the config).

## I can't tell my devices apart

Unnamed devices show as `device-<hex>`, so give them names:

```sh
raemote devices list
raemote devices rename <node-id> "Leo's iPhone"
```

The phone can also name itself (**About → This device**), and it sends its name
whenever it pairs. Names are for your convenience only — they never affect who
can connect.

## Restrictive networks (relay unreachable)

Some networks block the infrastructure that Raemote uses. Configure an outbound
proxy (HTTP CONNECT; SOCKS URLs are accepted and treated as HTTP):

```sh
raemote config set network.proxy http://host:port
raemote restart
```

`doctor` will then check the proxy instead of probing the relay directly.

## SSH feels laggy on a local network

A fresh tunnel starts on a relay: the relay URL arrives from DNS immediately,
while the LAN address (mDNS) and hole-punched path appear about a second later.
`raemote ssh` prints the path it starts on:

```text
raemote: SSH over 192.168.3.219:34875 (11 ms)
raemote: SSH over relay https://aps1-1.relay.n0.iroh.link./ (1200 ms)
```

A direct path is 10–20 ms on a LAN. A relay path pays one round trip per
keystroke; the path usually upgrades within a second or two.

If a session that started fast turns slow, the tunnel lost its direct path:

- `ping` the server's LAN address. Wired LAN should be < 1 ms; high Wi-Fi
  average or jitter will feel slow on any path.
- Wi-Fi and Ethernet can both be advertised and may swap as paths change.
- Confirm the machines can reach each other without Raemote (see above). On
  macOS, mDNS needs Local Network permission for `raemoted`.
- On different networks or restrictive NAT, point both machines at a nearby
  relay with `network.relay_url` (same value on both, then `raemote restart`).
  The relay needs iroh-relay 1.6.0+ with `relay_urls`; for an older private
  relay only, set `network.min_relay_protocol_version = "v2"` temporarily.

## Notifications don't arrive

Notifications are opt-in per server and device. Check the chain from the
server outwards:

1. In the iOS app, open the paired server and confirm **Notifications** is on
   and shows **Registered** for this iPhone. Use **Send Test Notification**.
2. Run `raemote status` on the server. It prints whether push is enabled, the
   relay URL, the registered device count, and the cached plan (with the last
   entitlement refresh error, if any).
3. `raemote notify <device> --title hi --content test --dry-run` validates the
target and encrypts locally without contacting the relay; remove `--dry-run` to
send.
4. If the relay is unreachable, check that it serves HTTPS (plain HTTP is only
accepted for exact loopback hosts) and that the server can reach it. A
self-hosted relay needs its own APNs key and `APNsEnvironment` covering the
app's build: Debug sends development tokens, TestFlight/Release builds send
production tokens (use `both` for a shared sandbox relay).

Quota exhaustion is reported by the relay on every push; the next reset is
midnight UTC. Plan status comes from the relay's plan snapshot, refreshed by
`raemoted` every ten minutes and after a credential install. If a purchase is
not reflected, use **Restore Purchases** in the app and then check
`raemote status` again.

The Notifications tab in the app shows recent history (newest 100, cleared when
the server is removed) and today's account-wide usage as reported through the
paired server.

## The service doesn't start at login

```sh
raemote service install
raemote service status
```

On Linux, the installer runs `loginctl enable-linger` so the user service
survives logout; if that failed, run it manually.

## An update is installed but the daemon is still the old version

`raemote status` showing two versions means the new binaries are on disk and
the old daemon is still serving because a device is connected. The detached
worker restarts it when sessions end, or after `RAEMOTE_ACTIVATE_GRACE_SECS`
(default 900 s). Apply it now (drops live sessions):

```sh
raemote service restart
```

Previous binaries stay in `~/.raemote/previous-bin` and are restored if the new
daemon fails to start. Details are in `~/.raemote/update-status.json` and
`~/.raemote/update.log`. Re-running the installer while an update is pending is
safe.

## "raemote X is available"

That is the once-a-day release check. Apply it with:

```sh
raemote update
raemote update --check      # only report current/latest
```

If you prefer the original one-liner, `raemote update` is only a wrapper around
the official `install.sh`; both paths behave the same. Set
`RAEMOTE_NO_UPDATE_CHECK=1` to turn the automatic hint off.

When the binary is installed outside `~/.local/bin`, `raemote update` checks
that the directory is writable and asks for confirmation before updating it.
Use `raemote update --no-confirm` for a one-shot non-interactive update (or to
skip the question); an unwritable directory is still refused.

## An app shows an error page

- **"Couldn't reach the app"** — the app stopped or moved. Start it on the
  computer, then refresh the app list.
- **"took too long to respond"** — the app is busy; try again.
- **"unknown app"** — the app is gone from the list; tap refresh in the app.

## HTTPS apps

Discovery and proxying are HTTP-only for now. An app that only speaks HTTPS is
not reachable through Raemote yet; add it manually only if it also serves HTTP.

## An SSH session dropped and the terminal prints mouse junk

When a session ends ungracefully (Wi-Fi change, sleep, daemon restart), a
full-screen app inside it cannot restore the terminal modes it enabled. Mouse
motion may then arrive as escape text such as `35;51;35M`, and pastes show
`00~`/`01~`.

`raemote ssh` resets those modes when its `ssh` child exits non-zero and prints
`raemote: SSH tunnel closed: <reason>` on that path. To recover a terminal by
hand:

```sh
printf '\033[?1049l\033[?1000l\033[?1002l\033[?1003l\033[?1006l\033[?2004l'
```

`reset` (or Ghostty's *Reset Terminal*) also clears the screen. In
`raemote ssh --proxy` mode, `ssh`/`scp` own the terminal, so run the `printf`
(or `reset`) after a drop.

## Getting help

Gather `raemote doctor --json` and a few lines from `raemote logs`, then open an
issue: <https://github.com/raemote/raemote_cli/issues>. For security problems,
follow [`SECURITY.md`](../SECURITY.md) instead of opening a public issue.
