# Raemote push relay

This crate is the APNs relay and entitlement service for Raemote. It is a
clean-room Rust implementation; no Bark code is copied.

It deliberately never sees notification plaintext. A paired server encrypts
the title, content, and tap target with a per-device AES-256-GCM key before
signing the request. The relay only receives the ciphertext metadata, stores
APNs tokens encrypted at rest, and forwards an APNs payload that the iOS
Notification Service Extension can decrypt.

## Run locally without an Apple account

```bash
cargo run -p raemote-push-relay -- \
  --listen 127.0.0.1:8787 \
  --database ./dev.sqlite \
  --mock-apns ./dev-apns.jsonl \
  --apns-topic com.example.raemote \
  --dev-server-node <64-hex-server-node-id> \
  --dev-server-token dev-token-at-least-16
```

The relay generates `dev.sqlite.master-key` next to the database if no
`--master-key`/`RAEMOTE_RELAY_MASTER_KEY` is supplied. Back it up; losing it
makes every stored APNs token unreadable and forces devices to re-register.

Point `raemoted` at the same machine:

```bash
raemote config set push.relay_url http://127.0.0.1:8787
raemote config set push.server_token dev-token-at-least-16
raemote config set push.allow_insecure_loopback true
raemote config set push.enabled true
raemote reload
```

`--mock-apns` writes each outgoing request to the JSONL file. It can emulate
`200`, `410`, `413`, `429`, and `5xx` responses with `--mock-apns-status` and
`--mock-apns-reason`, so error cleanup and quota paths are testable without
Apple.

## Admin bootstrap

Admin commands operate directly on the SQLite database and are never exposed
on the public listener.

```bash
cargo run -p raemote-push-relay -- admin create-account
cargo run -p raemote-push-relay -- admin enroll-server \
  --account-id <account-uuid> --node <server-node-id>
```

`create-account` prints the account verifier once. `enroll-server` prints the
server token once. Store both in the iOS Keychain/`raemoted` respectively.
`enroll-server` rotates the token when the node is already enrolled under the
same account, and refuses to move a node between accounts.

Other admin commands:

```text
admin set-plan --account-id <uuid> --plan premium --status active --valid-until <unix>
admin set-suspended --account-id <uuid> --suspended true
admin revoke-server --server-id <uuid>
admin show-account --account-id <uuid>
admin delete-account --account-id <uuid>
```

## Real APNs

```bash
cargo run -p raemote-push-relay -- \
  --listen 127.0.0.1:8787 \
  --database ./dev.sqlite \
  --apns-env development \
  --apns-key ./AuthKey_XXXXXXXXXX.p8 \
  --apns-key-id XXXXXXXXXX \
  --apns-team-id XXXXXXXXXX \
  --apns-topic top.raemote.connector \
  --apple-product-id com.raemote.premium.monthly \
  --apple-product-id com.raemote.premium.yearly
```

The `.p8` is an APNs Auth Key from the Apple Developer portal. Do not commit
it. Development builds use the sandbox host; TestFlight/App Store builds use
`--apns-env production`.

## App Store Server Notifications V2

`POST /v1/apple/notifications` verifies the signed notification before it can
change an account:

- the ES256 JWS must be signed by a leaf carrying Apple's App Store marker OID
  (`1.2.840.113635.100.6.11.1`), issued by an intermediate carrying Apple's
  WWDR marker OID (`1.2.840.113635.100.6.2.1`), chained to the pinned
  **Apple Root CA - G3** certificate;
- the outer notification and the inner transaction JWS are both verified;
- the bundle id must be one of the `--apns-topic` values, and the product id
  must be one of the `--apple-product-id` values;
- the notification environment must match the relay's `--apns-env`
  (`development` accepts `Sandbox`, `production` accepts `Production`);
- `appAccountToken` is required, and the transaction cannot move an existing
  `originalTransactionId` to a different Raemote account.

When no `--apple-product-id` is supplied, the endpoint fails closed with
`apple_verification_unconfigured`; the `admin set-plan` commands remain an
operator-only development path, never a public grant.

## Production notes

- Put TLS in front of the relay. Plain HTTP is accepted only for exact
  loopback hosts by `raemoted`.
- Keep the database, relay master key, and APNs `.p8` out of the git tree.
- Expose only `/healthz`, `/v1/devices`, and `/v1/push` publicly. The current
  build exposes the entitlement refresh route as well; keep it behind the
  same authenticated surface.
- The per-device rate limiter is in memory and assumes one relay instance.
  Move it to a shared store before running multiple instances.
- `POST /v1/servers` (public self-enrollment) is intentionally disabled.
  Account/server issuance is operator-only until the App Store entitlement
  service and App Attest work land.
- App Store Server Notifications fail closed until
  `--apple-product-id` is configured. The relay never accepts self-claimed
  plans, and `admin set-plan` is for local development and support actions
  only.
