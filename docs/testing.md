# Testing

Automated tests cover logic; the manual matrix covers what only exists on a real
phone, a real network, and a real release.

## Automated

Server (from `raemote_cli/`):

```sh
cargo test
cargo clippy --all-targets
sh scripts/test-install-upgrade.sh
sh scripts/test-update-command.sh
```

iOS (from `raemote_ios/Raemote Connector/`):

```sh
xcodebuild -project "Raemote Connector.xcodeproj" -scheme "Raemote Connector" \
  -destination 'generic/platform=iOS Simulator' build

xcodebuild -project "Raemote Connector.xcodeproj" -scheme "Raemote Connector" \
  -destination 'platform=iOS Simulator,name=iPhone 17' test
```

Push relay and entitlement (from each repository's `worker/`):

```sh
cd raemote_push_relay/worker && pnpm run typecheck && pnpm test
cd raemote_entitlement/worker && pnpm run typecheck && pnpm test
```

Server unit tests cover token minting/expiry/lockout, revocation and
persistence, per-device scopes and invitations, rate/concurrency limiters, IPC,
discovery filtering and title parsing, proxy rewriting, connector app ports,
SSH helpers, update checks, push envelope/signing/routes, and the endpoint
watchdog. iOS tests cover proxy request rewriting/auth, invite access logic,
`OwnedFileDescriptor`, SSH key blobs, and terminal font metrics. Relay tests
cover signed push flow, idempotency, quota, rate limits, admin provisioning,
entitlement plan snapshots, invalid APNs tokens, and the frozen signature
vector; entitlement tests cover account/plan flows, StoreKit verification,
server enrollment, and Apple notification handling.

## Manual matrix

Run this before a release on a physical phone and a real server. Record each
row; file anything that fails.

### A. Install and service

| ID | Steps | Expected |
| --- | --- | --- |
| A1 | On a clean machine (`HOME=$(mktemp -d)`), run the install one-liner. | Downloads the latest release, verifies checksums, installs `raemote`/`raemoted`, creates a `0700` config, prints the pairing link + QR. |
| A2 | `raemote status` then `raemote doctor`. | Reports node id, paired/connected counts, discovery count; checks pass (exit 0) or give a next step. |
| A3 | `raemote service status`; log out and back in. | Service is installed and the daemon runs again after login. |
| A4 | Re-run the installer over an existing install. | Node id and paired devices are unchanged; daemon restarts on the new version. |
| A5 | `install.sh --uninstall`; then `--uninstall --purge`. | Binaries and service removed; `--purge` also removes `~/.raemote`. |
| A6 | Over `raemote ssh`, run the installer (no `--restart-now`). | Session stays alive; installer exits 0 with `"activation":"deferred"`; daemon switches versions after logout (or grace period). |
| A7 | During a deferred update, run `raemote service restart`. | New daemon starts immediately; SSH session drops; `status` shows the installed version. |

### B. Pairing, access, and invites

| ID | Steps | Expected |
| --- | --- | --- |
| B1 | `raemote pair`; scan with the app and also paste the link via **Manual Setup**. | Apps appear. |
| B2 | Wait past the TTL, then try the old link. | Rejected; mint a new link. |
| B3 | `raemote pair --ports 3000`; pair a device. | Device sees only port 3000; direct URL to another app returns 403. |
| B4 | Restricted device invites another device via **Invite Device…** (same access and narrowed). | New device never gets more than the inviter's scope. |
| B5 | `raemote devices access <id> --ports 3000,8080`, then `--all`. | Access updates immediately; persists across restart. |
| B6 | `raemote devices list` / `rename <id> "Name"`. | Shows each device's name, node id, and access; app can name itself in About. |

### C. Revocation

| ID | Steps | Expected |
| --- | --- | --- |
| C1 | `raemote devices revoke <node-id>`. | Device disappears from the list. |
| C2 | Use the revoked device; restart the daemon and retry. | Refused immediately and after restart. |
| C3 | Re-pair the device with a fresh link. | Access is restored. |

### D. Connection and persistence

| ID | Steps | Expected |
| --- | --- | --- |
| D1 | `raemote restart`; reboot the machine. | Devices stay paired; apps stay; connection recovers. |
| D2 | Lock/unlock the phone; background/foreground the app. | Reconnects without re-pairing. |
| D3 | Switch Wi-Fi ↔ cellular; put the server to sleep then wake it. | Reconnects or shows a clear reason. |
| D4 | Open an app, leave it, reopen it. | Nothing keeps running behind the screen; Safari site data survives for that app's origin. |
| D5 | Long-press connection status or open Connection Logs. | Only entries for that server (plus global events) appear. |

### E. Network and relays

| ID | Steps | Expected |
| --- | --- | --- |
| E1 | Run with no proxy on an open network. | Direct path is established (relay only when needed). |
| E2 | Block iroh infrastructure, then run `raemote doctor`. | Relay check fails with a hint pointing at the outbound proxy. |
| E3 | Set `[network] proxy` (or `all_proxy`) and restart. | Works through the proxy; `doctor` shows it reachable. |
| E4 | Kill the network entirely, then use the app. | Clear reason appears (no silent hang); recovers when network returns. |

### F. Discovery and apps

| ID | Steps | Expected |
| --- | --- | --- |
| F1 | Start a new local web app; tap refresh. | It appears without waiting for the scan interval. |
| F2 | Stop an app. | It disappears on the next scan. |
| F3 | Run a local HTTP proxy (e.g. xray). | Not listed. |
| F4 | `raemote apps hide <name>`, then `unhide <host:port>`. | Hides and returns immediately. |
| F5 | `raemote apps add myserver 8080` for a missed app. | Appears and routes. |
| F6 | Open an app whose server is stopped. | Readable error page appears (not raw JSON). |
| F7 | Open an app with heavy assets and a token-gated app with a launch path. | Page renders; relative/absolute assets load; cookie persists. |

### G. Diagnostics

| ID | Steps | Expected |
| --- | --- | --- |
| G1 | `raemote logs -n 50`; `raemote logs --follow`. | Recent activity shows; follow streams; Ctrl-C exits cleanly. |
| G2 | `raemote doctor --json`. | Valid JSON with `ok` and `checks`. |
| G3 | Stop the daemon, then run `raemote doctor`. | Fails (exit 1) with a "start it" hint. |
| G4 | `raemote status --json`. | Includes `active_connections`, `relay_urls`, `bound_sockets`, watchdog fields. |

### H. SSH (optional)

| ID | Steps | Expected |
| --- | --- | --- |
| H1 | With `sshd.enabled = false`, open SSH Shell / dial `raemote/ssh/0`. | Not shown; stream closed 503. |
| H2 | Enable `sshd.enabled`; run `raemote ssh [user@]<id>`. | Starts over relay or LAN and prints the path; password/key/agent work. |
| H3 | On iOS, open **SSH Public Key**, pick a classic key type and confirm; then log in with the key and with a password. | Confirmation alert appears; exported line works; password fallback works. |
| H4 | On iOS, change terminal font family and size, open a full-screen app, rotate, show keyboard. | Grid reflows; font reset works; cursor stays above keyboard; session stays connected. |
| H5 | Kill the SSH tunnel mid-session. | Terminal restores mouse/bracketed-paste/alt-screen/layout modes (non-`--proxy` modes). |
| H6 | `scp -o ProxyCommand="raemote ssh --proxy <id>" …`. | File transfers with a clean stdout stream. |

### I. Push notifications and Pro (optional)

| ID | Steps | Expected |
| --- | --- | --- |
| I1 | `raemote notify` + enable notifications for a paired server in the app. | Device registers; a test notification arrives with no plaintext visible to the relay. |
| I2 | Disable a server toggle and send again. | Notification does not arrive for that server. |
| I3 | Subscribe to Pro in App Store sandbox. | App Store sends the server notification; plan updates to Pro and the daily notification quota increases to the Pro tier limit. |
| I4 | Restore purchases and cancel/renew flow. | Restore is idempotent; plan updates on renewal/expiry; **Delete Raemote Account** removes push account data. |
| I5 | Open the **Notifications** tab after several pushes and open one. | History shows the newest entries once each; tapping opens the target app/SSH/server; today's quota matches `raemote status`. |

## Recorded results

| Date | Version | Tester | Failures |
| --- | --- | --- | --- |
| | | | |
