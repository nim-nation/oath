## oath/oauth — OAuth2 protocol core.
##
## Authorization Code + PKCE, Device Authorization Grant, state, linking and
## account resolution. This module knows `oath` users and stores, but never
## HTTP, cookies, sessions or SQL. The transport and the consumer live in
## `breeze/oauth`.
##
## Everything here is a value or a port: a fake transport and fake stores are
## enough to test the full protocol.

import std/[result, strutils, uri]
import std/base64
import std/crypto/sha2
import ./[errors, ids, store, auth]

type
  OAuthProfile* = object
    provider*: string
    subject*: string
    email*: string
    emailVerified*: bool
    login*: string
    avatarUrl*: string

  TokenSet* = object
    accessToken*: string
    tokenType*: string
    scope*: string
    expiresIn*: int64

  ProviderDeviceStart* = object
    deviceCode*: string
    userCode*: string
    verificationUri*: string
    expiresIn*: int64
    interval*: int64

  DeviceStartPublic* = object
    deviceCode*: string
    userCode*: string
    verificationUri*: string
    expiresIn*: int64
    interval*: int64

  DevicePollKind* = enum
    dpPending, dpSlowDown, dpAuthorized, dpDenied, dpExpired

  DevicePoll* = object
    kind*: DevicePollKind
    token*: TokenSet
    interval*: int64

  DeviceResolution* = object
    kind*: DevicePollKind
    interval*: int64
    profile*: OAuthProfile
    resolution*: AccountResolution

  OAuthErrorKind* = enum
    oeStateInvalid, oeStateExpired, oeStateReused, oeStateMismatch,
    oePkceInvalid, oeProviderUnavailable, oeProviderRejected,
    oeProfileIncomplete, oeEmailMissing, oeEmailUnverified,
    oeEmailConflict, oeIdentityConflict, oeLinkRequired,
    oeLastCredential, oeRateLimited, oeInternal

  OAuthError* = object
    kind*: OAuthErrorKind
    detail*: string

  OAuthStoreErrorKind* = enum
    oseNotFound, oseConflict, oseExpired, oseReused, oseUnavailable, oseInternal

  OAuthStoreError* = object
    kind*: OAuthStoreErrorKind
    detail*: string

  OAuthState* = object
    stateHash*: string
    provider*: string
    mode*: string
    userPublicId*: string
    pkceVerifier*: string
    redirectAfter*: string
    createdAt*: int64
    expiresAt*: int64
    consumedAt*: int64

  OAuthStateStore* = ref object
    create*: proc (s: OAuthState): Result[bool, OAuthStoreError] {.closure.}
    consume*: proc (stateHash: string; now: int64):
      Result[OAuthState, OAuthStoreError] {.closure.}
    purge*: proc (now: int64): Result[int, OAuthStoreError] {.closure.}

  DeviceFlow* = object
    deviceHash*: string
    provider*: string
    providerDeviceCode*: string
    userCodeHash*: string
    interval*: int64
    createdAt*: int64
    expiresAt*: int64
    lastPollAt*: int64
    consumedAt*: int64
    status*: string

  DeviceFlowStore* = ref object
    create*: proc (f: DeviceFlow): Result[bool, OAuthStoreError] {.closure.}
    byDeviceHash*: proc (deviceHash: string):
      Result[DeviceFlow, OAuthStoreError] {.closure.}
    beginPoll*: proc (deviceHash: string; now: int64):
      Result[DeviceFlow, OAuthStoreError] {.closure.}
    updateInterval*: proc (deviceHash: string; interval: int64; now: int64):
      Result[bool, OAuthStoreError] {.closure.}
    complete*: proc (deviceHash: string; status: string; now: int64):
      Result[bool, OAuthStoreError] {.closure.}
    purge*: proc (now: int64): Result[int, OAuthStoreError] {.closure.}

  SecretBox* = ref object
    seal*: proc (plaintext, aad: string): Result[string, OAuthError] {.closure.}
    open*: proc (sealed, aad: string): Result[string, OAuthError] {.closure.}

  ExternalIdentity* = object
    provider*: string
    subject*: string
    userPublicId*: string
    email*: string
    emailVerified*: bool
    login*: string
    avatarUrl*: string
    createdAt*: int64
    lastLoginAt*: int64

  ExternalIdentityStore* = ref object
    byProviderSubject*: proc (provider, subject: string):
      Result[ExternalIdentity, AuthStoreError] {.closure.}
    byUser*: proc (userPublicId: string):
      Result[seq[ExternalIdentity], AuthStoreError] {.closure.}
    link*: proc (identity: ExternalIdentity):
      Result[bool, AuthStoreError] {.closure.}
    createWithIdentity*: proc (identity: ExternalIdentity; defaultRole: string):
      Result[UserRecord, AuthStoreError] {.closure.}
    touch*: proc (provider, subject: string; now: int64):
      Result[bool, AuthStoreError] {.closure.}
    unlink*: proc (provider, subject: string):
      Result[bool, AuthStoreError] {.closure.}

  OAuthEvent* = object
    at*: int64
    provider*: string
    subjectHash*: string
    userPublicId*: string
    kind*: string
    ipHash*: string
    detail*: string

  OAuthAudit* = ref object
    record*: proc (e: OAuthEvent): Result[bool, OAuthError] {.closure.}

  RateLimiter* = ref object
    hit*: proc (key: string; windowSeconds, limit: int; now: int64):
      Result[bool, OAuthError] {.closure.}   # false = limit exceeded

  ResolutionKind* = enum
    rkLogin, rkCreated, rkLinked, rkLinkRequired, rkConflict

  AccountResolution* = object
    kind*: ResolutionKind
    user*: UserRecord
    identity*: ExternalIdentity

  OAuthResult* = object
    profile*: OAuthProfile
    resolution*: AccountResolution
    redirectAfter*: string

  LoginStart* = object
    state*: string
    codeChallenge*: string
    expiresAt*: int64

  OAuthTransport* = ref object
    exchangeCode*: proc (code, verifier: string): Result[TokenSet, OAuthError] {.closure.}
    fetchProfile*: proc (token: string): Result[OAuthProfile, OAuthError] {.closure.}
    deviceStart*: proc (): Result[ProviderDeviceStart, OAuthError] {.closure.}
    devicePoll*: proc (deviceCode: string): Result[DevicePoll, OAuthError] {.closure.}

func oauthError*(kind: OAuthErrorKind; detail = ""): OAuthError =
  OAuthError(kind: kind, detail: detail)

func oauthStoreError*(kind: OAuthStoreErrorKind; detail = ""): OAuthStoreError =
  OAuthStoreError(kind: kind, detail: detail)

func mapStore(e: OAuthStoreError): OAuthError =
  case e.kind
  of oseNotFound: oauthError(oeStateInvalid, e.detail)
  of oseConflict: oauthError(oeStateReused, e.detail)
  of oseExpired: oauthError(oeStateExpired, e.detail)
  of oseReused: oauthError(oeStateReused, e.detail)
  of oseUnavailable, oseInternal: oauthError(oeInternal, e.detail)

func mapAuth(e: AuthStoreError): OAuthError =
  case e.kind
  of aseNotFound: oauthError(oeIdentityConflict, e.detail)
  of aseConflict: oauthError(oeEmailConflict, e.detail)
  of aseUnavailable, aseInternal: oauthError(oeInternal, e.detail)

proc randomToken(n: int): Result[string, OAuthError] =
  case randomBytes(n)
  of Ok(b): result = ok[string, OAuthError](encodeUrlSafe(b))
  of Err(e): result = err[string, OAuthError](
    oauthError(oeInternal, e.detail))

proc pkceVerifier*(): Result[string, OAuthError] =
  ## 32 random bytes, URL-safe and unpadded: 43 characters.
  result = randomToken(32)

proc pkceChallenge*(verifier: string): Result[string, OAuthError] =
  ## S256 challenge for a verifier. The verifier must be 43..128 characters
  ## of the RFC 7636 unreserved set.
  if verifier.len < 43 or verifier.len > 128:
    return err[string, OAuthError](
      oauthError(oePkceInvalid, "verifier length"))
  var i = 0
  while i < verifier.len:
    let c = verifier[i]
    if not (c in {'a'..'z', 'A'..'Z', '0'..'9', '-', '.', '_', '~'}):
      return err[string, OAuthError](
        oauthError(oePkceInvalid, "verifier characters"))
    inc i
  result = ok[string, OAuthError](encodeUrlSafe(sha256(verifier)))

proc stateHash*(state: string): string =
  ## What the state store persists. The raw state only lives in the cookie.
  result = hashToken(state)

proc isLocalPath*(path: string): bool =
  ## Absolute local path only. Decode once, then reject protocol-relative,
  ## backslash, control-character and dot-dot tricks.
  if path.len == 0 or path[0] != '/':
    return false
  if path.startsWith("//") or path.startsWith("/\\"):
    return false
  var decoded = path
  try:
    decoded = decodeUrl(path)
  except:
    return false
  if decoded.startsWith("//") or decoded.startsWith("/\\"):
    return false
  var i = 0
  while i < decoded.len:
    if ord(decoded[i]) < 0x20 or decoded[i] == '\\':
      return false
    inc i
  var start = 0
  i = 0
  while i <= decoded.len:
    if i == decoded.len or decoded[i] == '/':
      let segment = decoded[start ..< i]
      if segment == "..":
        return false
      start = i + 1
    inc i
  result = true

proc beginLogin*(provider, redirectAfter: string; states: OAuthStateStore;
                 now, ttlSeconds: int64; mode = "login";
                 userPublicId = ""): Result[LoginStart, OAuthError] =
  ## Create a one-time state row and return the values the transport needs.
  if provider.len == 0:
    return err[LoginStart, OAuthError](oauthError(oeStateInvalid, "provider"))
  if ttlSeconds <= 0:
    return err[LoginStart, OAuthError](oauthError(oeInternal, "state TTL"))
  if mode != "login" and mode != "link":
    return err[LoginStart, OAuthError](oauthError(oeStateInvalid, "mode"))
  if mode == "link" and userPublicId.len == 0:
    return err[LoginStart, OAuthError](
      oauthError(oeStateInvalid, "link needs a user"))
  if redirectAfter.len > 0 and not isLocalPath(redirectAfter):
    return err[LoginStart, OAuthError](
      oauthError(oeStateInvalid, "redirect must be local"))
  var state = ""
  case randomToken(32)
  of Ok(v): state = v
  of Err(e): return err[LoginStart, OAuthError](e)
  var verifier = ""
  case pkceVerifier()
  of Ok(v): verifier = v
  of Err(e): return err[LoginStart, OAuthError](e)
  var challenge = ""
  case pkceChallenge(verifier)
  of Ok(v): challenge = v
  of Err(e): return err[LoginStart, OAuthError](e)
  let expiresAt = now + ttlSeconds
  let rec = OAuthState(
    stateHash: stateHash(state), provider: provider, mode: mode,
    userPublicId: userPublicId, pkceVerifier: verifier,
    redirectAfter: redirectAfter, createdAt: now, expiresAt: expiresAt,
    consumedAt: 0)
  case states.create(rec)
  of Ok(_):
    result = ok[LoginStart, OAuthError](
      LoginStart(state: state, codeChallenge: challenge, expiresAt: expiresAt))
  of Err(e):
    result = err[LoginStart, OAuthError](mapStore(e))

proc consumeState*(states: OAuthStateStore; state, provider: string;
                   now: int64): Result[OAuthState, OAuthError] =
  if state.len == 0:
    return err[OAuthState, OAuthError](oauthError(oeStateInvalid, "empty"))
  case states.consume(stateHash(state), now)
  of Ok(s):
    if s.provider != provider:
      return err[OAuthState, OAuthError](
        oauthError(oeStateMismatch, "provider"))
    result = ok[OAuthState, OAuthError](s)
  of Err(e):
    result = err[OAuthState, OAuthError](mapStore(e))

proc finishLogin*(state: OAuthState; code: string; transport: OAuthTransport):
    Result[OAuthProfile, OAuthError] =
  ## Exchange the code, fetch the profile and discard the provider token.
  if code.len == 0:
    return err[OAuthProfile, OAuthError](
      oauthError(oeProviderRejected, "missing code"))
  var token = TokenSet()
  case transport.exchangeCode(code, state.pkceVerifier)
  of Ok(t): token = t
  of Err(e): return err[OAuthProfile, OAuthError](e)
  if token.accessToken.len == 0:
    return err[OAuthProfile, OAuthError](
      oauthError(oeProviderRejected, "missing access token"))
  case transport.fetchProfile(token.accessToken)
  of Ok(p):
    if p.provider != state.provider:
      return err[OAuthProfile, OAuthError](
        oauthError(oeProviderRejected, "provider mismatch"))
    if p.subject.len == 0:
      return err[OAuthProfile, OAuthError](
        oauthError(oeProfileIncomplete, "missing subject"))
    result = ok[OAuthProfile, OAuthError](p)
  of Err(e):
    result = err[OAuthProfile, OAuthError](e)

proc identityOf(profile: OAuthProfile; userPublicId: string;
                now: int64): ExternalIdentity =
  ExternalIdentity(
    provider: profile.provider, subject: profile.subject,
    userPublicId: userPublicId, email: normalizeEmail(profile.email),
    emailVerified: profile.emailVerified, login: profile.login,
    avatarUrl: profile.avatarUrl, createdAt: now, lastLoginAt: now)

proc resolveAccount*(profile: OAuthProfile; users: UserStore;
                     accounts: ExternalIdentityStore; defaultRole: string;
                     now: int64): Result[AccountResolution, OAuthError] =
  ## Resolve an existing identity, create a passwordless account, or ask the
  ## consumer to link explicitly. It never auto-links by email.
  if profile.provider.len == 0 or profile.subject.len == 0:
    return err[AccountResolution, OAuthError](
      oauthError(oeProfileIncomplete, "provider or subject"))
  case accounts.byProviderSubject(profile.provider, profile.subject)
  of Ok(identity):
    case users.byPublicId(identity.userPublicId)
    of Ok(u):
      discard accounts.touch(profile.provider, profile.subject, now)
      result = ok[AccountResolution, OAuthError](
        AccountResolution(kind: rkLogin, user: u, identity: identity))
    of Err(e):
      result = err[AccountResolution, OAuthError](mapAuth(e))
  of Err(e):
    if e.kind != aseNotFound:
      return err[AccountResolution, OAuthError](mapAuth(e))
    if profile.email.len == 0:
      return err[AccountResolution, OAuthError](
        oauthError(oeEmailMissing, "provider returned no email"))
    let email = normalizeEmail(profile.email)
    case users.byEmail(email)
    of Ok(u):
      result = ok[AccountResolution, OAuthError](
        AccountResolution(kind: rkLinkRequired, user: u))
    of Err(found):
      if found.kind != aseNotFound:
        return err[AccountResolution, OAuthError](mapAuth(found))
      var publicId = ""
      case newPublicId()
      of Ok(v): publicId = v
      of Err(e2):
        return err[AccountResolution, OAuthError](
          oauthError(oeInternal, e2.detail))
      let identity = identityOf(profile, publicId, now)
      case accounts.createWithIdentity(identity, defaultRole)
      of Ok(u):
        result = ok[AccountResolution, OAuthError](
          AccountResolution(kind: rkCreated, user: u, identity: identity))
      of Err(e2):
        if e2.kind == aseConflict:
          # A concurrent create or a local account won the email. Re-read and
          # ask for an explicit link instead of returning a 500.
          case users.byEmail(email)
          of Ok(u2):
            result = ok[AccountResolution, OAuthError](
              AccountResolution(kind: rkLinkRequired, user: u2))
          of Err(_):
            result = err[AccountResolution, OAuthError](
              oauthError(oeEmailConflict, e2.detail))
        else:
          result = err[AccountResolution, OAuthError](mapAuth(e2))

proc linkIdentity*(profile: OAuthProfile; userPublicId: string;
                   users: UserStore; accounts: ExternalIdentityStore;
                   now: int64): Result[ExternalIdentity, OAuthError] =
  ## Explicitly attach a provider identity to an authenticated local user.
  if userPublicId.len == 0:
    return err[ExternalIdentity, OAuthError](
      oauthError(oeIdentityConflict, "missing user"))
  if profile.provider.len == 0 or profile.subject.len == 0:
    return err[ExternalIdentity, OAuthError](
      oauthError(oeProfileIncomplete, "provider or subject"))
  case users.byPublicId(userPublicId)
  of Ok(_): discard
  of Err(e):
    return err[ExternalIdentity, OAuthError](mapAuth(e))
  case accounts.byProviderSubject(profile.provider, profile.subject)
  of Ok(existing):
    if existing.userPublicId == userPublicId:
      result = ok[ExternalIdentity, OAuthError](existing)
    else:
      result = err[ExternalIdentity, OAuthError](
        oauthError(oeIdentityConflict, "identity belongs to another user"))
  of Err(e):
    if e.kind != aseNotFound:
      return err[ExternalIdentity, OAuthError](mapAuth(e))
    if profile.email.len > 0:
      case users.byEmail(normalizeEmail(profile.email))
      of Ok(u):
        if u.publicId != userPublicId:
          return err[ExternalIdentity, OAuthError](
            oauthError(oeEmailConflict, "email belongs to another user"))
      of Err(found):
        if found.kind != aseNotFound:
          return err[ExternalIdentity, OAuthError](mapAuth(found))
    case accounts.byUser(userPublicId)
    of Ok(ids):
      var i = 0
      while i < ids.len:
        if ids[i].provider == profile.provider:
          return err[ExternalIdentity, OAuthError](
            oauthError(oeIdentityConflict, "user already has this provider"))
        inc i
    of Err(e2):
      return err[ExternalIdentity, OAuthError](mapAuth(e2))
    let identity = identityOf(profile, userPublicId, now)
    case accounts.link(identity)
    of Ok(found):
      if found:
        result = ok[ExternalIdentity, OAuthError](identity)
      else:
        result = err[ExternalIdentity, OAuthError](
          oauthError(oeIdentityConflict, "link was not created"))
    of Err(e2):
      result = err[ExternalIdentity, OAuthError](mapAuth(e2))

proc unlinkIdentity*(provider, subject, userPublicId: string;
                     users: UserStore; accounts: ExternalIdentityStore):
    Result[bool, OAuthError] =
  ## Remove an identity unless it is the only credential of a passwordless
  ## account.
  if provider.len == 0 or subject.len == 0 or userPublicId.len == 0:
    return err[bool, OAuthError](oauthError(oeIdentityConflict, "missing key"))
  case accounts.byProviderSubject(provider, subject)
  of Ok(identity):
    if identity.userPublicId != userPublicId:
      return err[bool, OAuthError](
        oauthError(oeIdentityConflict, "identity belongs to another user"))
  of Err(e):
    if e.kind == aseNotFound:
      return ok[bool, OAuthError](false)
    return err[bool, OAuthError](mapAuth(e))
  case users.byPublicId(userPublicId)
  of Ok(u):
    if u.passwordHash.len == 0:
      case accounts.byUser(userPublicId)
      of Ok(ids):
        if ids.len <= 1:
          return err[bool, OAuthError](
            oauthError(oeLastCredential, "last credential"))
      of Err(e):
        return err[bool, OAuthError](mapAuth(e))
  of Err(e):
    return err[bool, OAuthError](mapAuth(e))
  case accounts.unlink(provider, subject)
  of Ok(found): result = ok[bool, OAuthError](found)
  of Err(e): result = err[bool, OAuthError](mapAuth(e))

proc beginDevice*(provider: string; transport: OAuthTransport;
                  flows: DeviceFlowStore; box: SecretBox;
                  now, ttlSeconds: int64): Result[DeviceStartPublic, OAuthError] =
  ## Ask the provider for a device code and store its secret encrypted.
  if provider.len == 0:
    return err[DeviceStartPublic, OAuthError](
      oauthError(oeProviderUnavailable, "provider"))
  if ttlSeconds <= 0:
    return err[DeviceStartPublic, OAuthError](
      oauthError(oeInternal, "device TTL"))
  var start = ProviderDeviceStart()
  case transport.deviceStart()
  of Ok(s): start = s
  of Err(e): return err[DeviceStartPublic, OAuthError](e)
  if start.deviceCode.len == 0 or start.userCode.len == 0:
    return err[DeviceStartPublic, OAuthError](
      oauthError(oeProviderRejected, "device start"))
  var deviceCode = ""
  case randomToken(32)
  of Ok(v): deviceCode = v
  of Err(e): return err[DeviceStartPublic, OAuthError](e)
  let deviceHash = hashToken(deviceCode)
  let aad = deviceHash & provider
  var sealed = ""
  case box.seal(start.deviceCode, aad)
  of Ok(v): sealed = v
  of Err(e): return err[DeviceStartPublic, OAuthError](e)
  let interval = if start.interval > 0: start.interval else: 5'i64
  let expiresIn = if start.expiresIn > 0: start.expiresIn else: ttlSeconds
  let rec = DeviceFlow(
    deviceHash: deviceHash, provider: provider,
    providerDeviceCode: sealed, userCodeHash: hashToken(start.userCode),
    interval: interval, createdAt: now, expiresAt: now + expiresIn,
    lastPollAt: 0, consumedAt: 0, status: "pending")
  case flows.create(rec)
  of Ok(_):
    result = ok[DeviceStartPublic, OAuthError](DeviceStartPublic(
      deviceCode: deviceCode, userCode: start.userCode,
      verificationUri: start.verificationUri, expiresIn: expiresIn,
      interval: interval))
  of Err(e):
    result = err[DeviceStartPublic, OAuthError](mapStore(e))

proc pollDevice*(deviceCode: string; flows: DeviceFlowStore;
                 transport: OAuthTransport; box: SecretBox;
                 users: UserStore; accounts: ExternalIdentityStore;
                 defaultRole: string; now: int64):
    Result[DeviceResolution, OAuthError] =
  ## One poll. The store owns the interval/expiry CAS; the core owns the
  ## provider state machine and account resolution.
  if deviceCode.len == 0:
    return err[DeviceResolution, OAuthError](
      oauthError(oeStateInvalid, "empty device code"))
  let deviceHash = hashToken(deviceCode)
  var flow = DeviceFlow()
  case flows.beginPoll(deviceHash, now)
  of Ok(f): flow = f
  of Err(e):
    if e.kind == oseConflict:
      return err[DeviceResolution, OAuthError](
        oauthError(oeRateLimited, e.detail))
    return err[DeviceResolution, OAuthError](mapStore(e))
  let aad = flow.deviceHash & flow.provider
  var providerCode = ""
  case box.open(flow.providerDeviceCode, aad)
  of Ok(v): providerCode = v
  of Err(e): return err[DeviceResolution, OAuthError](e)
  case transport.devicePoll(providerCode)
  of Ok(poll):
    case poll.kind
    of dpPending:
      result = ok[DeviceResolution, OAuthError](
        DeviceResolution(kind: dpPending, interval: flow.interval))
    of dpSlowDown:
      let next = flow.interval + 5
      discard flows.updateInterval(deviceHash, next, now)
      result = ok[DeviceResolution, OAuthError](
        DeviceResolution(kind: dpSlowDown, interval: next))
    of dpDenied:
      discard flows.complete(deviceHash, "denied", now)
      result = ok[DeviceResolution, OAuthError](
        DeviceResolution(kind: dpDenied))
    of dpExpired:
      discard flows.complete(deviceHash, "expired", now)
      result = ok[DeviceResolution, OAuthError](
        DeviceResolution(kind: dpExpired))
    of dpAuthorized:
      if poll.token.accessToken.len == 0:
        return err[DeviceResolution, OAuthError](
          oauthError(oeProviderRejected, "missing access token"))
      case transport.fetchProfile(poll.token.accessToken)
      of Ok(profile):
        case resolveAccount(profile, users, accounts, defaultRole, now)
        of Ok(res):
          case flows.complete(deviceHash, "authorized", now)
          of Ok(_):
            result = ok[DeviceResolution, OAuthError](DeviceResolution(
              kind: dpAuthorized, interval: flow.interval, profile: profile,
              resolution: res))
          of Err(e):
            result = err[DeviceResolution, OAuthError](mapStore(e))
        of Err(e):
          result = err[DeviceResolution, OAuthError](e)
      of Err(e):
        result = err[DeviceResolution, OAuthError](e)
  of Err(e):
    result = err[DeviceResolution, OAuthError](e)

proc safeLocalPath*(path: string; allowlist: seq[string] = @[]): bool =
  ## A local path plus the optional prefix allowlist. The `/` prefix means
  ## every local path; a specific prefix also matches its children.
  if not isLocalPath(path):
    return false
  if allowlist.len == 0:
    return true
  var decoded = path
  try:
    decoded = decodeUrl(path)
  except:
    return false
  var i = 0
  while i < allowlist.len:
    var prefix = allowlist[i]
    if prefix.len > 1 and prefix.endsWith("/"):
      prefix.setLen(prefix.len - 1)
    if prefix.len > 0:
      if prefix == "/":
        return true
      if decoded == prefix:
        return true
      if decoded.startsWith(prefix) and decoded.len > prefix.len and
          decoded[prefix.len] == '/':
        return true
    inc i
  result = false