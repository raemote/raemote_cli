# How Raemote works

A short explanation of what happens when you install Raemote, pair a phone, and
open an app.

## Two pieces

- **The server** (`raemoted`) runs on your computer. It finds the web apps
  already listening on localhost and keeps a private connection ready.
- **The client** — the iOS app or `raemote connect` — lists those apps and
  opens them.

No account or cloud service sits in the middle.

## Pairing

Every server and client has a local cryptographic identity. When you scan a
pairing QR code or paste its link:

1. The link carries the server's identity and a short-lived token.
2. The client presents the token.
3. The server stores the client's identity in `~/.raemote/authorized_nodes`.

After that, the client is recognized by identity; the token is not needed
again. Manage trusted devices with:

```sh
raemote devices list
raemote devices rename <node-id> "My iPhone"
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
and probes new origins with a single `GET /`. Apps that look like web pages are
added to the catalog. Nothing is port-scanned and nothing is exposed publicly.

Discovered apps are temporary. You can add or hide entries:

```sh
raemote apps add myserver 8080
raemote apps hide 127.0.0.1:10808
```

`raemote discover --verbose` explains why each listener was included or
skipped.

## What Raemote does not do

- It does not publish apps to the public Internet.
- It does not replace an app's own login.
- Per-device app scopes do not restrict SSH.

See [`threat-model.md`](threat-model.md) for the security model.
