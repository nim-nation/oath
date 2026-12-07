# oath/oauth — OAuth2 protocol core

`oath/oauth` is the HTTP-free half of the OAuth2 client. It owns the protocol
state machine and the account policy; `breeze/oauth` owns HTTP, routes,
cookies and SQLite.

## Boundaries

| Concern | `oath/oauth` | `breeze/oauth` |
|---|---|---|
| PKCE, state, device state machine | yes | no |
| Linking and account resolution | yes | no |
| Token exchange / userinfo | no | yes |
| Routes, cookies, session | no | consumer |
| SQLite | port | adapter |

The core never imports `std/httpclient`, `stratus`, `anchor`, `helm` or
`breeze/auth`. `oath/ci/check.sh` enforces it.

## Login flow

```nim
import oath/oauth

case beginLogin("github", "/settings", states, now, 600)
of Ok(s):
  # Put s.state in the browser cookie and redirect with s.codeChallenge.
  discard
of Err(e):
  discard

# On the callback, after the cookie matches the query state:
case consumeState(states, state, "github", now)
of Ok(st):
  case finishLogin(st, code, transport)
  of Ok(profile): discard  # resolveAccount(profile, ...)
  of Err(e): discard
of Err(e):
  discard
```

- `beginLogin` stores `sha256(state)`, the PKCE verifier and an expiry. The raw
  state only leaves in the cookie; an external `redirectAfter` is rejected.
- `isLocalPath`/`safeLocalPath` reject absolute URLs, `//`, backslash,
  control characters and `..`; a `/` allowlist entry means every local path.
- `consumeState` is a single-use CAS in the store. A second use is
  `oeStateReused`; an expired row is `oeStateExpired`.
- `finishLogin` exchanges the code and fetches the profile. The provider access
  token is used once and discarded.

## Account resolution

`resolveAccount(profile, users, accounts, defaultRole, now)` returns:

| Outcome | When |
|---|---|
| `rkLogin` | `(provider, subject)` already exists |
| `rkCreated` | no local user with that email; account + identity created atomically |
| `rkLinkRequired` | a local user already owns the email; **no auto-link** |
| error `oeEmailMissing` | provider returned no email and the account is new |

The default is deliberately conservative: an email match is never enough to
take over an account. The app must authenticate the local user and call
`linkIdentity`.

## Linking and unlinking

- `linkIdentity` verifies the local user exists, the identity is not already
  owned by someone else, the provider email does not belong to another user,
  and the user does not already have an identity from that provider.
- `unlinkIdentity` verifies the identity belongs to the user and refuses to
  remove the last credential of a passwordless account (`oeLastCredential`).
- Linking never changes the local email.

## Device flow

- `beginDevice` asks the provider for a device code, creates a library handle,
  stores the provider code in the `SecretBox` and returns
  `device_code`/`user_code`/`verification_uri`.
- `pollDevice` enforces the interval in the store, maps
  pending/slow_down/denied/expired/authorized, resolves the account on success
  and returns `DeviceResolution`.
- The provider access token is discarded; the consumer issues its own token.

## Security invariants

- PKCE S256; verifier 43..128 chars of the RFC 7636 set.
- State is one-time and short-lived; the browser cookie binds it to the user
  agent, so a table-only state cannot be used for login CSRF.
- No auto-link by email.
- No provider token in the database.
- Device codes are encrypted at rest by the `SecretBox` port.
- `safeLocalPath` rejects absolute URLs, `//`, backslash, control characters
  and `..` segments.
- Errors never carry tokens, codes or provider details.

## Tests

`tests/test_oauth.nim` covers PKCE (RFC 7636 vector), state reuse/expiry,
account creation, link-required, foreign identity, last credential, device
pending/slow_down/denied/authorized and redirect safety. It runs **61 checks**
with a fake transport and fake stores.

## Pending

- OIDC ID-token validation is `sigil` phase 3, not this module.
- Real provider smoke tests (GitHub/GitLab/Gitea) live with the transport.
- No OIDC provider: signing needs asymmetric keys the stdlib does not expose.