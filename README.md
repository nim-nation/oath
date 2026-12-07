# oath

Authentication for Nimony: **passwords, principals, opaque refresh rotation
and HS256 access tokens**.

`oath` knows `sigil` (JWT) and `aegis` (`Principal`). It never knows HTTP,
cookies, sessions or SQL. `breeze/auth` applies sessions and Bearer headers;
`breeze/auth_store` supplies the SQL adapters.

## Passwords

```nim
case newPasswordHasher()              # 600k iterations by default
of Ok(hasher):
  case registerAccount(users, "ada@example.com", "correct horse", hasher)
  of Ok(user): discard
  of Err(e): echo "register: ", e.kind

  case authenticate(users, "ada@example.com", "correct horse", hasher)
  of Ok(principal): discard          # identity only; roles come from aegis
  of Err(e): echo "login: ", e.kind
of Err(e): echo "hasher: ", e.kind
```

- PBKDF2-HMAC-SHA256, PHC string, constant-time verification.
- Unknown emails pay for a dummy verification and get the same generic error.
- `authenticate` upgrades the stored hash transparently when `needsRehash`
  is true. It uses `updatePasswordHash`, which does **not** bump
  `auth_version`: a rehash is not a password change.
- Emails are normalized to lowercase; registration enforces 8 bytes minimum,
  hashing caps at 1024 bytes.

## Refresh tokens

```nim
case startRefresh(refresh, principal, ttlSeconds = 30 * 24 * 3600, now)
of Ok(token):
  # send token.token to the client; only its SHA-256 is stored
  discard
of Err(e): discard

case rotateRefresh(refresh, users, presented, ttlSeconds, now)
of Ok(rotated):
  # rotated.token is the next refresh token
  discard
of Err(e):
  # aeRefreshReused means the family was revoked on purpose
  discard
```

- 256-bit opaque token, URL-safe, stored as SHA-256 only.
- Single use, rotating, reuse detection, family revocation, expiry.
- Logout calls `revokeRefresh`; it is idempotent.
- `revokeAllForUser` revokes every family; `changePassword` verifies the
  current password, revokes all families, stores the new hash and bumps
  `auth_version`.

## Access tokens

```nim
let key = hmacKey("at least 32 bytes of secret......")
let cfg = accessConfig("example-api", "example-web")   # 900 s

case signAccess(principal, key, cfg, now)
of Ok(token): discard
of Err(e): discard

case verifyAccess(token.token, key, cfg, now)
of Ok(p): discard        # signature, issuer, audience, exp and typ checked
of Err(e): discard
```

The access token carries `sub` (public id), `scope`, `authv` and a signed
`roles` snapshot. It is a short-lived cache, not the source of truth: the
`authv` field is the seam for immediate revocation later.

## OAuth2 client

`oath/oauth` is the HTTP-free protocol core: Authorization Code + PKCE,
Device Authorization Grant, one-time state, explicit linking and account
resolution. It never creates sessions or app tokens.

```nim
import oath/oauth

case beginLogin("github", "/settings", states, now, 600)
of Ok(s):
  # redirect to the provider with s.state and s.codeChallenge
  discard
of Err(e): discard

case consumeState(states, state, "github", now)
of Ok(st):
  case finishLogin(st, code, transport)
  of Ok(profile): discard
  of Err(e): discard
of Err(e): discard
```

- `resolveAccount` creates a passwordless account or returns `rkLinkRequired`;
it never auto-links by email.
- `linkIdentity` / `unlinkIdentity` enforce provider uniqueness and the last
credential rule.
- `beginDevice` / `pollDevice` implement the device state machine.
- `safeLocalPath` validates the post-login redirect.

The transport, routes, SQLite stores and the `OAuthConsumer` seam live in
`breeze/oauth`, `breeze/oauth_routes` and `breeze/oauth_store`. Full core
reference: [docs/oauth.md](docs/oauth.md).

## What lives elsewhere

| Concern | Package |
|---|---|
| HTTP guards, Bearer + session, `kPrincipal` | `breeze/auth` |
| Users/roles/refresh schema and SQLite stores | `breeze/auth_store` |
| Roles, permissions, decisions | `aegis` |
| JWT format and verification | `sigil` |
| OAuth2 transport, routes and SQLite stores | `breeze/oauth`, `breeze/oauth_routes`, `breeze/oauth_store` |
| Server-side sessions and cookies | `helm`, `anchor` |

## Account versioning

`UserStore.setPassword` and `UserStore.bumpAuthVersion` increment
`auth_version`. A browser session stores the version it logged in with; when
the values diverge, `breeze/auth` destroys the session. API access tokens
carry the version as `authv` and will be checked against a cache in phase D.

## Deliberate gaps

`docs/roadmap.md` records UUIDv7, the ideal refresh model, account
lifecycle, rate limiting, device management, immediate revocation,
asymmetric access tokens, MFA and service-to-service. `docs/security.md`
lists the invariants and current limits.