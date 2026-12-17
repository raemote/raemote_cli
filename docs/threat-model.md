# Threat Model

What Raemote protects, what it does not, and the assumptions behind its trust
model.

## Assets

- Server identity (`~/.raemote/secret.key`)
- Paired device identities (`~/.raemote/authorized_nodes`)
- Per-device app access scopes (`~/.raemote/device_scopes`)
- Local web applications reachable through the daemon
- Configuration (`~/.raemote/config.toml`), including an optional push server
  credential
- Optional push material: per-device notification keys and APNs tokens

## Actors

- **Owner** — has shell access; can pair, revoke, and read logs.
- **Paired device** — a phone, tablet, or computer in the trusted set.
- **Pairing link / QR** — a short-lived, high-entropy token plus the server node
  id.
- **Network / relay operators** — untrusted; forward encrypted packets and see
  connection metadata.
- **Push relay** — trusted for delivery, quotas, and encrypted APNs token
  storage; never trusted with notification plaintext or plan changes.
- **Entitlement service** — private control plane; trusted for Apple purchase
  verification, accounts, plans, and server-credential issuance; never handles
  APNs tokens or notification content.

## Protocols

Clients and the daemon use three separate iroh ALPNs:

| ALPN | Accepts | Exchange | Limits |
| --- | --- | --- | --- |
| `raemote/bind/0` | any identity | one plain-text token line, reply `OK` or `DENY`, then close | bind concurrency cap (default 50), 10 s timeout |
| `raemote/0` | paired identities only | multiplexed HTTP/1 API and app proxy | per-device concurrency cap and rate limit |
| `raemote/ssh/0` | paired identities with an SSH grant, only when `[sshd] enabled = true` | one raw byte stream to `127.0.0.1:<sshd.port>` | one session per connection |

Authorization happens before the HTTP parser or proxy runs. An unpaired peer
dials `raemote/0` and is closed with iroh error code `401` before any stream is
accepted. `raemote/ssh/0` additionally requires the device's own SSH grant
(withheld by default for restricted links and narrowed invitations; stored in
`~/.raemote/device_ssh` and fail-closed when corrupt) and closes with `403`
without it; with SSH disabled, it closes with `503`.

SSH is not implemented by Raemote: it carries bytes to the machine's own
`sshd`, which handles authentication and the shell.

## Push requests

`raemoted` authenticates each push to the relay with its server bearer token
plus an Ed25519 signature over the method, path, timestamp, nonce, and exact
body. The payload (title, body, tap target) is encrypted end to end with a
per-device AES-256-GCM key; the relay receives only routing metadata and
ciphertext. The relay stores APNs tokens encrypted at rest and binds each server
token to one account and iroh node. Plan snapshots come only from the operator
admin API; a server cannot declare itself Pro.

## What Raemote protects

1. **Transport confidentiality and integrity.** All traffic runs over iroh
   (QUIC/TLS), end to end. Relays cannot read or modify it.
2. **Access control by device identity.** Knowing the server node id is not
   enough; only paired devices may use the serve API.
3. **No public exposure.** Apps stay on loopback and are reached only through a
   paired connection.
4. **Bounded pairing window.** The pairing token is 256-bit, compared in
   constant time, expires (default 300 s), and can be invalidated after failed
   attempts.
5. **Revocation.** Revoked devices are refused on their next request.
6. **Device identity at rest.** The iOS identity key lives in the device-only
   Keychain; it is not synced to iCloud or backed up.
7. **Per-device access scopes.** A link minted with `raemote pair --ports …`
   grants only those app ports. Restricted devices do not see other apps and
   get `403` on direct requests.
8. **Device-to-device invitations.** A paired device can mint a one-time
   invitation. An invitation cannot exceed the inviter's scope.
9. **Optional SSH access.** Off by default; when enabled, only paired devices
   with an explicit SSH grant can reach the host's `sshd`. Restricted links and
   narrowed invitations withhold SSH by default, and an invitation can never
   carry a wider SSH grant than its inviter.
10. **Push confidentiality.** Notification content never leaves the device pair
    in plaintext.
11. **Secure loopback origins.** Both clients bridge each app to a publicly
    trusted HTTPS origin (`https://<app-slug>-<node8>.r.pulsealkaid.com:<port>`).
    The wildcard certificate's private key is published on purpose: the
    `*.r.pulsealkaid.com` namespace only resolves to loopback, so possessing
    the key enables no network man-in-the-middle.

## What Raemote does not protect

- **An app's own authentication.** Raemote secures transport and device access;
  app logins still apply.
- **A compromised paired device.** Anyone with an unlocked paired device has
  that device's access — app ports plus SSH only if that device was granted
  SSH.
- **A compromised or malicious server owner.** Raemote trusts the machine owner.
- **Metadata.** Relays and network observers can see that a connection happened
  and its endpoints; the push relay sees routing metadata and ciphertext sizes.
- **Other local processes on the same device.** The published loopback
  wildcard key lets a local process bind the app's port and present the same
  hostname. The per-launch gate secret (iOS) and the port being held by the
  client (desktop) limit this, and the namespace never resolves off-device.

## Mitigations

| Surface | Mitigation |
| --- | --- |
| Pairing token guessing | 256-bit token, constant-time compare, expiry, failed-attempt lockout |
| Replayed pairing/invitation links | Short TTL; invitations are one-time |
| Unauthorized serve or SSH connections | Device allowlist checked before a stream is accepted |
| Unauthenticated peer reaching HTTP parser or proxy | Separate ALPN; bind handler only reads one bounded token line |
| Paired device reaching an out-of-scope app | Port scope checked on every `/app/` request and filtered listings; corrupt scope denies all |
| Restricted inviter widening access | Invite ports must be a subset of the inviter's live scope; an inviter without SSH cannot pass SSH on |
| Revoked device with an open connection | Authorization re-checked per request |
| Corrupt trust store | `~/.raemote` is `0700`; corrupt stores fail closed |
| Resource exhaustion by a paired device | Per-device rate and concurrency limits |
| Other local apps reaching an iOS loopback proxy | Per-launch 256-bit gate secret; 403 before any iroh stream; HTTPS + Secure cookie |
| Duplicate daemons | Single-instance OS lock on `~/.raemote/daemon.lock` |
| Local log disclosure | Logs under `~/.raemote`, rotating and capped |
| Outbound proxy trust | Optional and explicit; proxies iroh relay/discovery HTTP(S) only |
| Push forgery or replay | Server bearer token + Ed25519 signature, timestamp, single-use nonce, node binding |
| Plaintext exposure to relay/APNs | AES-256-GCM per-device envelope; only routing metadata leaves the pair |

## Assumptions and limitations

- **No independent audit yet.** Early releases should be treated accordingly.
- **HTTP-only discovery and proxying.** HTTPS origins are not supported yet.
- **Device names are display-only.** Access is keyed on node id.
- **macOS visibility.** Without root, discovery sees only the current user's
  processes.
- **Local host trust.** A local attacker who can read the owner's files can read
  the server key.
- **Pairing lockout is server-wide.** An attacker who can reach the bind ALPN and
  knows the node id can revoke the active pairing token. Existing paired devices
  keep working; mint a fresh token with `raemote pair`.
- **A compromised paired device can invite another device.** Invitations are
  one-time, short-lived, logged, and bounded by the inviter's scope. Set
  `bind.allow_invites = false` to disable them.
- **Scopes are port-granular.** Two apps sharing a port are one unit.
- **A pinned `bind.token` takes its scope from `bind.allow_ports`.** Set both
  together to keep a restricted link across restarts.
- **Hosted services see what their trust tables say they see.** The push relay
  sees ciphertext and routing metadata; the entitlement service sees App Store
  transaction data and account/plan mappings. Neither sees notification content.
