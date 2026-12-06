# oath — security invariants

## Passwords

- PBKDF2-HMAC-SHA256, unique 16-byte salt, 600k iterations by default,
  32-byte key, PHC encoding, constant-time comparison.
- The unknown-email path performs a dummy verification and returns the same
  error as a wrong password. The same applies to an existing account without
  a password hash: it pays the dummy cost instead of short-circuiting.
- Password input is capped at 1024 bytes before hashing.
- A malformed PHC string never verifies: decoded salt and hash must both be
  non-empty, and the iteration count is bounded.
- `setPassword` and `bumpAuthVersion` increment `auth_version`; a browser
  session with an old `ver` is destroyed on the next request.
- A transparent rehash uses `updatePasswordHash`, which does not bump the
  version. Rehashing must never invalidate the login that triggered it.
- `changePassword` revokes every refresh family before storing the new hash.
  If the update fails the user is logged out; that is the safe side.

## Refresh tokens

- 256 bits from the system CSPRNG, stored only as SHA-256.
- Refresh rotation is single use. A used token presented again revokes its
  entire family.
- The old token is burned before the new row is created. If the insert fails
  the session is lost; never leave two live tokens.
- The refresh row carries the principal `scope`; a scoped login keeps its
  tenant across rotations.
- TTL must be positive; zero or negative is a configuration error.

## Access tokens

- HS256, 900 seconds by default, `typ == "access"`, `sub` = public id.
- `verifyAccess` checks signature, `iss`, `aud`, `exp` and `typ`. Algorithm is
  a caller parameter, never read from the token.
- Roles in an access token are a signed snapshot: trustworthy but stale until
  expiry. The database remains the source of truth for login, refresh and
  sessions.
- A weak key is a server configuration error (`aeInternal`), not a 401.
- `sub` is the public id; never put the autoincrement key in a token.

## Errors and logs

- Error `detail` fields never contain tokens, passwords, hashes or keys.
- A 500 response never echoes the store detail to the client.
- The core contains no HTTP and no SQL, which keeps the authentication attack
  surface independent from the transport and the adapter.

## Deliberate limits

- No rate limiting or account lockout yet.
- No email verification or password reset yet.
- No MFA/passkeys yet.
- Bearer access tokens are not checked against `auth_version` per request;
  they expire in 900 s. Immediate revocation is a later phase.