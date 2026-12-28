# How Raemote works

A short explanation of what happens when you install Raemote, pair a device,
and open an app, an SSH session, or a notification target.

## Two pieces

- **The server** (`raemoted`) runs on your computer. It finds the web apps
  already listening on localhost and keeps a private connection ready.
- **The client** — the iOS app, `raemote connect`, or `raemote ssh` — lists those
  apps and opens them (or carries a terminal) over that connection.

No account or cloud service sits in the middle. The optional push service is
described below.

## Pairing

Every server and client has a local cryptographic identity. When you scan a
pairing QR code or paste its link:

1. The link carries the server's identity and a short-lived token.
2. The client presents the token.
3. The server stores the client's identity in `~/.raemote/authorized_nodes`.

After that, the client is recognized by identity; the token is not needed
again. A pairing link can carry an app allowlist (`raemote pair --ports …`), and
a paired device can invite another device with the same access or a narrower
selection. Manage trusted devices with:

```sh
raemote devices list
raemote devices rename <node-id> "My iPhone"
raemote devices access <node-id> --ports 8096,3000
raemote devices revoke <node-id>
```

Unnamed devices show as `device-<hex>`. The app can set its own name in
**About → This device**. Server names come from the hostname or config `name`,
with an optional per-server alias in the app.

## Connection

Clients and servers try to connect directly. On the same LAN, `raemoted`
advertises its iroh endpoint over Bonjour (`_irohv1._udp`), so clients can reach
it without waiting for relay or public DNS discovery. When a direct path is
unavailable, a public iroh relay forwards the traffic.

Either way the connection is end-to-end encrypted: a relay sees endpoints and
timing, not contents.

Three application protocols run over it: `raemote/bind/0` pairs a device;
`raemote/0` serves the hub HTTP API and reverse-proxies apps; `raemote/ssh/0`
carries one raw SSH stream to the host's own `sshd` when SSH forwarding is
enabled.

On the client side, each app is bridged to loopback under its own stable, publicly
trusted HTTPS origin (`https://<app-slug>-<node8>.r.pulsealkaid.com:<port>`).
The whole `*.r.pulsealkaid.com` namespace resolves to loopback; the clients
share one wildcard certificate cached locally. The key is public by design — the
namespace never resolves off-device — and every app gets its own secure cookie
jar, Passkey/WebAuthn origin and PWA-capable origin.

## Staying connected

`raemoted` watches its network path. If the relay task stalls (repeated
`dropping message for relay actor, channel is full` log lines) or no relay has
been connected for 15 minutes, it rebuilds its endpoint in place: same node id,
pairing token, paired devices, and catalog, with fresh sockets.

A rebuild waits for active sessions to end, then backs off from 5 minutes up to
30 minutes. `raemote status` shows rebuild count and reason.

## Discovery

Every `discovery.interval_secs` (default 30 s), the daemon reads the OS
listening-socket table, filters out non-web ports/processes and local proxies,
and probes new origins with a single `GET /`, falling back to HTTPS when plain
HTTP is not a credible web app. Discovered HTTPS listeners use a permissive
TLS client because local reverse proxies commonly use self-signed certificates.
Apps that look like web pages are added to the catalog. Nothing is port-scanned
and nothing is exposed publicly.

Discovered apps are temporary. You can add, expose, or hide entries:

```sh
raemote apps add myserver 8080
raemote apps hide 127.0.0.1:10808
raemote expose 5000 --name scratch            # runtime-only, until restart
raemote expose https://wiki.internal --name wiki  # vhost / reverse proxy
raemote expose 5000 --persist                 # write a [[apps]] entry
raemote unexpose scratch
```

`raemote expose` validates the target by probing it first. A URL host is sent
as the HTTP `Host` header and TLS server name while the socket connects to
loopback, so reverse-proxy vhosts work without DNS or hosts changes. Use
`--ttl <secs>` for a temporary app (good for agent-generated previews) and
`--insecure` for a local HTTPS certificate. `raemote discover --verbose`
explains why each listener was included or skipped.

## Notifications

Push is opt-in. When you turn notifications on for a server in the iOS app, the
app creates a per-device AES-256-GCM key and registers the phone's APNs token
through the server. To send a notification, `raemoted` encrypts the title, body,
and tap destination with that key, signs the request with its iroh identity, and
hands it to a push relay. The relay stores encrypted APNs tokens, binds devices,
enforces daily quotas, and forwards ciphertext to Apple; it never sees the
notification content. A user's iPhone and iPad share one invisible account
(via iCloud Keychain when available) and can both register with the server;
family members with their own Apple ID/account can enroll the same server too.
`raemoted` keeps one credential per account and routes each phone's push
through its own account's credential and quota.

You can also produce notifications without writing cron glue: `raemote webhook
enable` runs a token-protected local HTTP intake (`POST /v1/notify`), and the
daemon's built-in alerts announce a new release, low disk space, and configured
deadlines. Both fan out through the same encrypted per-device path, and
`raemote notify --all` does the same from scripts.

The official iOS app uses Raemote's hosted relay and entitlement service. The
entitlement service verifies App Store purchases and issues server-scoped relay
credentials through invisible accounts; it never sees notification content or
APNs tokens. You can run your own push relay instead — see
[`raemote_push_relay`](https://github.com/raemote/raemote_push_relay) — and a
self-hosted deployment does not involve the entitlement service. Core
tunnelling, SSH, and encryption are free; the relay sets each account's push
quota and device/server limits.

## What Raemote does not do

- It does not publish apps to the public Internet.
- It does not replace an app's own login.
- SSH is a separate per-device grant, independent of app port scopes.

See [`threat-model.md`](threat-model.md) for the security model.
