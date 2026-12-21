# Privacy Policy

This policy covers the Raemote Connector app and the Raemote server
(`raemote` / `raemoted`).

## The short version

- The core product works without an account or sign-in.
- No advertising, analytics, or tracking.
- Your apps, pairing, and settings stay on your devices.
- Optional push notifications and subscriptions contact Raemote services with
  only the data described below.

## On your computer

Under `~/.raemote/`:

- `secret.key` — the server's private identity key;
- `authorized_nodes` and `device_scopes` — paired device identities and their
  app access;
- `config.toml` — settings, including an optional push relay token and server
  credential when push is enabled (the primary account);
- `push/credentials.json` — additional per-account server credentials installed
  by paired phones, plus each phone's credential association;
- logs and update-check cache.

These stay on your machine.

## On your phone

In the app's container and Keychain:

- the device's iroh private key in the Keychain, marked device-only;
- paired servers (node ids, names, cached app lists);
- per-app state: local proxy port, optional launch path, cached icons;
- web data (cookies, local storage) kept by iOS so logins survive;
- optional SSH keys in the Keychain, and recent SSH destinations;
- optional push settings and notification encryption keys;
- if you use push or a subscription, an anonymous account id and verifier in
  the Keychain (synced via iCloud Keychain across devices on the same Apple ID
  when available, otherwise device-only).

## Optional push notifications

Push is off by default. When enabled:

- The app registers an APNs device token with the configured push relay. The
  hosted relay stores it encrypted at rest.
- Your server sends encrypted notification payloads to that relay, which
  forwards them to APNs and the phone. The relay and APNs see routing metadata
  (device/message ids, timestamps, sizes), not the title, body, or tap target.
- The hosted relay stores an anonymous account id, plan snapshot, server
  credential hash, and device registration so it can enforce quotas.
- A self-hosted relay is operated by you under your own policy.

## Purchases and plans

App Store purchases are processed by Apple. To verify a subscription and
activate a plan, the app creates an anonymous account id on the device and
sends it with the App Store signed transaction to Raemote's entitlement
service. It does not receive your Apple ID or payment details. The resulting
plan snapshot is shared with the push relay.

## Network traffic

- Traffic between the app and your server is end-to-end encrypted over iroh.
- When a direct path is unavailable, an iroh relay forwards encrypted packets
  and can see connection metadata (endpoints, timing, size), not contents.
- Update checks contact GitHub or Gitee at most once a day for the latest
  release version.
- Push notifications use the configured push relay and Apple's APNs.

## Third parties

- **iroh** — relay and discovery infrastructure operated by
  [n0](https://www.iroh.computer/), subject to their terms.
- **Apple** — APNs, StoreKit, the Keychain, and Safari/the web view.
- **GitHub / Gitee** — release downloads and update checks.

## Children and sensitive data

Raemote is a self-hosted tool: you choose what to expose through it.

## Changes

This policy lives in the repository and will be updated there as the product
changes.

## Contact

Questions about privacy: **cool@lyuhj.top**
