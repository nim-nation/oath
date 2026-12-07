# oath — roadmap and deliberate gaps

## User ids: UUIDv7 is the future default

Today `public_id` is 128 random bits rendered as `usr_<base64url>`, generated
by `oath.newPublicId()`. It is `text` in the schema and it is the JWT `sub`;
the autoincrement `id` stays internal for joins.

UUIDv7 becomes the default **when the separate UUID package exists**. That is
outside this package's scope and is not implemented here. The seam is
`newPublicId`: swapping its body changes every new id and requires **no schema
migration**, because the column is already `text` and nothing parses the
prefix. Existing opaque ids remain valid forever.

## Refresh: baseline implemented, ideal documented

Implemented now:

- opaque 256-bit token, URL-safe;
- SHA-256 at rest, never the raw token;
- single use with rotation;
- reuse detection with family revocation;
- expiry and opportunistic purge;
- logout revokes the family.

The ideal model (from the auth-kit architecture) adds:

- a per-device record: user agent, IP, label, created/last-used;
- admin listing and revocation by user or device;
- optional binding to user agent / IP (opt-in, not default);
- CAS/version on the row for benign concurrent refresh (today a double
  refresh is treated as reuse and revokes the family);
- scheduled purge as a job instead of opportunistically;
- immediate access-token revocation through `authv` compared against the
  user's current version, or a `jti` denylist;
- asymmetric access tokens (EdDSA/RS256) so verifiers do not need the
  signing key, plus a JWKS endpoint.

What blocks the asymmetric half in Nimony 0.6.5:

- `std` **verifies** RSA/ECDSA but does not **sign**; there is no Ed25519;
- there is no JWE/AES for encrypted tokens;
- `sigil` phase 1 only verifies external OIDC tokens;
- there is no JWKS issuer.

HS256 is therefore the only self-contained issuance path today, and its
shared secret means every verifier can also mint. Do not describe it as
issuer/verifier separation.

## Authentication features

Not in this phase: MFA/TOTP, passkeys, email verification, password reset,
account lockout counters, login rate limiting and service-to-service
credentials. Each is additive; none changes the store contracts' identity
model.

## OAuth2 client (implemented, cross-package)

`oath/oauth` is the HTTP-free core for Authorization Code + PKCE, Device
Authorization Grant, state, linking and account resolution. It does not know
sessions or app tokens: that is the consumer's job. `breeze/oauth` carries
the transport/routes and exposes an `OAuthConsumer` hook; an app (Nimkeep or
any other) supplies session, token and UI.

Status: protocol core and tests are in `oath`; transport, routes, SQLite
stores and the opt-in `oath_consumer` are in `breeze`. Core reference:
[oauth.md](oauth.md). This is not OIDC: `sigil` validates OIDC ID tokens
later.

## Implementation phases

These are the phases after the MVP. They are additive: the identity model
(`public_id`, `UserStore`, `RefreshStore`) does not change.

### Phase A — account lifecycle

**Goal:** a real account can be created, verified and recovered.

Data:

- `email_verifications(id, user_id, token_hash, created_at, expires_at,
  consumed_at)` with `unique(token_hash)` and an index on `user_id`.
- `password_resets` with the same shape.
- `users.email_verified_at` (today only a bool exists; a timestamp is better
  for support and audit).

API in `oath`:

- `requestEmailVerification(users, mailer, email)` — always returns ok to
  avoid account enumeration; sends a single-use token.
- `confirmEmail(users, token)` — consumes the hash, sets `email_verified`.
- `requestPasswordReset(users, mailer, email)` — same anti-enumeration rule.
- `revokeAllForUser(users, refresh, publicId)` — **implemented**;
  `RefreshStore.revokeAllForUser` is already in the port.
- `resetPassword(users, refresh, token, newPassword, hasher)` — verifies the
  token, hashes, calls `setPassword` (which bumps `auth_version`), revokes
  every refresh family.
- `changePassword(users, refresh, publicId, current, new, hasher, now)` —
  **implemented**: verifies the current password, revokes every family, then
  updates and bumps.

Acceptance:

- Tokens are single use, hashed at rest, and expire.
- An unknown email and a known email produce the same response and similar
  timing.
- Reset revokes all API families and all browser sessions (the latter needs
  the session index in phase C).
- A reset/change cannot be replayed.

Risks: email delivery is infrastructure; do not put SMTP in `oath`. Pass a
`Mailer` port.

### Phase B — rate limiting and lockout

**Goal:** credential stuffing and refresh guessing are bounded.

- A `RateLimiter` port (`hit(key, window, limit): Result[bool, ...]`) with an
  in-memory and a SQL adapter.
- Keys: normalized email, IP, and `public_id` for refresh.
- Login: per email and per IP, sliding window; return `tooMany` with
  `Retry-After`.
- Refresh: per family and per IP.
- Reset/verification: per email and per IP.
- Lockout is a policy layer, not password state: `users.status = locked` is
  explicit and reversible; do not lock silently forever.
- Metrics: attempts, blocks, lockouts, by key type (never log raw emails in
  high-cardinality metrics; hash them).

Acceptance:

- The N+1th attempt in the window is 429.
- A successful login clears the email counter (or lowers it) without clearing
  the IP counter.
- Restart of the process does not silently reset a persistent limiter.

### Phase C — sessions and devices

**Goal:** the user can see and revoke their sessions.

- `refresh_tokens` gains `user_agent`, `ip`, `label`, `last_used_at`.
- `GET /api/sessions` lists families with device metadata.
- `DELETE /api/sessions/:familyId` revokes one family.
- `DELETE /api/sessions` revokes all families and bumps `auth_version`.
- Browser sessions need `helm` metadata: add `user_id` to `SessionRecord` or
  a side index (`session_user(session_key, public_id, created_at,
  last_seen)`), then list/revoke by user.
- Optional binding to user agent/IP is opt-in and documented as a tradeoff
  (mobile networks change IPs).

Acceptance:

- Revoking a family makes its refresh unusable immediately.
- Revoking all families leaves the current session usable only if the caller
  explicitly keeps it.
- Session listing never exposes token hashes or raw ids.

### Phase D — immediate access-token revocation

The `authv` claim exists but is only checked on the session path. Options:

1. **Version cache:** `public_id -> auth_version` in memory with a short TTL.
   On Bearer verification, reject if the token's `authv` is older. A
   `bumpAuthVersion` invalidates on the next cache refresh.
2. **`jti` denylist:** store revoked `jti` until `exp`. Exact, but memory and
   storage grow with revocations.
3. **Asymmetric tokens + introspection:** the issuer is the only signer; other
   services verify with JWKS and ask the issuer for revocation.

Start with (1) because `bumpAuthVersion` already exists. Document the TTL and
the maximum revocation delay.

Acceptance:

- After a bump, a Bearer token with an old `authv` is rejected within the
  documented window.
- A store failure during the version lookup fails closed (500/401, never
  allow).
- Session and Bearer paths agree on the same version source.

### Phase E — MFA and passkeys

- TOTP: secret encrypted at rest. Nimony std has no AES; use a KMS or a
  dedicated crypto package. Never store the secret in plaintext.
- Recovery codes: single use, hashed, shown once.
- `Principal.attrs["amr"]` = `pwd`, `totp`, `webauthn`; policies can require
  a method for sensitive actions.
- WebAuthn needs CBOR/COSE and signature verification. Evaluate a dedicated
  package; do not hand-roll it in `oath`.
- Step-up authentication for sensitive operations (change password, revoke
  all sessions).

### Phase F — asymmetric access tokens and JWKS

Blocked by the stdlib: it verifies RSA/ECDSA but does not sign, and there is
no Ed25519. When signing exists:

- `oath.signAccess` uses a private key; `sigil` verifies with a public key.
- Publish `/.well-known/jwks.json` with `kid` rotation.
- Multiple keys: sign with the current, verify with current + previous.
- Service-to-service can then verify without the signing key.

Until then: HS256 only. Every verifier can mint; do not deploy the same secret
to services that must not issue tokens.

### Phase G — service-to-service and OIDC

- Client credentials: `clients(id, public_id, secret_hash, scopes, status)`,
  hashed secrets, rotation, per-client rate limits.
- Service tokens carry `kind = pkService` and scopes; `aegis` already models
  `PrincipalKind`.
- OIDC consumer: `sigil` validates RS/PS/ES tokens; `breeze/auth` maps claims
  to a `Principal`. Do not auto-provision users without an explicit policy.
- OIDC provider: requires asymmetric signing and JWKS; not before phase F.

### Phase H — operations

- Scheduled purge of expired refresh tokens and sessions (job, not
  opportunistic), including revoked rows after the audit retention window.
- Key rotation for JWT (key ring) and cookies (`anchor` already supports
  previous keys).
- Metrics and alerts: login failures, refresh reuse, store errors, hash
  latency, active sessions.
- Audit retention policy for refresh/device events.

## Definition of done

A phase is done when:

1. Data changes have an idempotent migration and a rollback note.
2. `oath` tests cover the new flow with fake stores and fixed clocks.
3. `breeze/auth` tests cover the HTTP mapping and the guards.
4. The security doc names the failure modes and the fail-closed behavior.
5. The roadmap and README describe the user-facing flow.