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
raemote config set push.server_id 00000000-0000-4000-8000-000000000002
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

## Self-serve account, purchase, and server credentials

The iOS app owns an invisible account. It keeps a random 32-byte account master
key in the Keychain and sends the relay a 32-byte **verifier** derived from it
(for example `SHA-256(master_key)`), never the master key. The relay stores only
`SHA-256(verifier)`. Account requests use:

```http
Authorization: Bearer <verifier>
```

Create the account once (idempotent with the same verifier):

```http
POST /v1/accounts
Content-Type: application/json

{"account_id":"<uuid>","verifier":"<32-byte base64url>"}
```

The app sends StoreKit 2's `Transaction.jwsRepresentation` here after a purchase
or restore. The relay verifies the full Apple certificate chain, bundle id,
product id, environment, expiry, revocation, `appAccountToken`, and the
one-account-per-`originalTransactionId` rule before granting premium:

```http
POST /v1/accounts/<account_id>/purchase
Authorization: Bearer <verifier>
Content-Type: application/json

{"signed_transaction":"<StoreKit 2 JWS>"}
```

`jwsRepresentation` and `signedPayload` are accepted as aliases for the field.
Set `--apple-product-id` on the relay so the product allowlist is not empty.
Without it this route fails closed with
`apple_purchase_verification_unconfigured`.

After pairing a server, the iOS app asks the daemon for a short-lived
possession proof over the authenticated iroh channel:

```http
POST /_hub/push/enroll
```

`raemoted` returns `{node, timestamp, nonce, signature}`, signed with the
server's iroh Ed25519 key. The phone forwards that proof when it requests the
server credential. Requiring the signature prevents someone who only knows a
public node id from pre-enrolling (squatting) another user's server.

The node is the server's 64-character iroh Ed25519 public key. The plaintext
token is returned **once**; the relay stores only its SHA-256. If the node
already has a credential, set `rotate=true`, because the old plaintext token
cannot be recovered:

```http
POST /v1/accounts/<account_id>/servers/<node-hex>/credential
Authorization: Bearer <verifier>
Content-Type: application/json

{
  "rotate": false,
  "timestamp": 1760000000,
  "nonce": "<16-byte base64url>",
  "signature": "<64-byte base64url Ed25519 signature>"
}
```

Free accounts can have one active server; premium accounts can have ten. A
successful response includes `server_id` and `server_token`. The iOS app sends
both back to the paired daemon over iroh:

```http
PUT /_hub/push/credential
Content-Type: application/json

{
  "server_id": "<uuid>",
  "server_token": "<one-time token>",
  "relay_url": "https://push.raemote.example"
}
```

The daemon persists the credential in `config.toml`, enables push, and starts
refreshing its entitlement snapshot. The route rejects plain HTTP; local
development configures `push.relay_url` directly with
`push.allow_insecure_loopback=true` instead. For a manual/operator setup,
`raemote config set push.server_id …` and
`raemote config set push.server_token …` remain available.

Delete the account and all relay-side state (server tokens, device bindings,
APNs tokens, usage, transactions) with the same verifier. This does **not**
cancel the Apple subscription; the app must link to Manage Subscriptions:

```http
DELETE /v1/accounts/<account_id>
Authorization: Bearer <verifier>
```

The server token is scoped to one account + node. It can send governed pushes
and refresh the entitlement snapshot, but cannot purchase, manage/delete the
account, or issue another server token.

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
- For the IAP service, expose the authenticated account/purchase/credential
  routes plus `/healthz`, `/v1/devices`, `/v1/push`, and `/v1/usage`. The
  account verifier is a bearer credential: use TLS, rate-limit account
  creation, and never log request bodies. A local/operator-only deployment can
  keep the account routes unexposed until the iOS client is ready.
- The per-device rate limiter is in memory and assumes one relay instance.
  Move it to a shared store before running multiple instances.
- `POST /v1/servers` (unauthenticated self-enrollment) is intentionally
  disabled. Server credentials are issued only through the authenticated
  account route and require a fresh node-key signature; admin enrollment is
  for local bootstrap and support. App Attest and account-creation abuse
  controls still need to land before a public deployment.
- App Store Server Notifications fail closed until
  `--apple-product-id` is configured. The relay never accepts self-claimed
  plans, and `admin set-plan` is for local development and support actions
  only.
