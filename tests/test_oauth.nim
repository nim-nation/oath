import std/[syncio, assertions, result, strutils]
import oath
import oath/oauth

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

proc eqStr(got, want, what: string) =
  inc checks
  if got != want:
    raiseAssert("FAIL: " & what & " (got '" & got & "', want '" & want & "')")

# ------------------------------------------------------------- fake users --

type
  FakeUsers = ref object
    rows: seq[UserRecord]
    nextId: int64

proc newFakeUsers(): FakeUsers =
  FakeUsers(rows: @[], nextId: 0)

proc addUser(f: FakeUsers; publicId, email, passwordHash: string;
             verified = false): UserRecord =
  inc f.nextId
  result = UserRecord(id: f.nextId, publicId: publicId, email: email,
                      passwordHash: passwordHash, status: userStatusActive,
                      emailVerified: verified, authVersion: 1)
  f.rows.add result

proc userStore(f: FakeUsers): UserStore =
  UserStore(
    byEmail: proc (email: string): Result[UserRecord, AuthStoreError] {.closure.} =
      let normalized = normalizeEmail(email)
      var i = 0
      while i < f.rows.len:
        if f.rows[i].email == normalized:
          return ok[UserRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[UserRecord, AuthStoreError](authStoreError(aseNotFound)),
    byPublicId: proc (publicId: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          return ok[UserRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[UserRecord, AuthStoreError](authStoreError(aseNotFound)),
    create: proc (publicId, email, passwordHash: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      let normalized = normalizeEmail(email)
      var i = 0
      while i < f.rows.len:
        if f.rows[i].email == normalized:
          return err[UserRecord, AuthStoreError](
            authStoreError(aseConflict, normalized))
        inc i
      result = ok[UserRecord, AuthStoreError](
        f.addUser(publicId, normalized, passwordHash)),
    setPassword: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          f.rows[i].passwordHash = passwordHash
          inc f.rows[i].authVersion
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    updatePasswordHash: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          f.rows[i].passwordHash = passwordHash
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    setStatus: proc (publicId, status: string):
        Result[bool, AuthStoreError] {.closure.} =
      result = ok[bool, AuthStoreError](true),
    bumpAuthVersion: proc (publicId: string):
        Result[int64, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          inc f.rows[i].authVersion
          return ok[int64, AuthStoreError](f.rows[i].authVersion)
        inc i
      result = err[int64, AuthStoreError](authStoreError(aseNotFound)))

# -------------------------------------------------------- fake identities --

type
  FakeIdentities = ref object
    rows: seq[ExternalIdentity]
    users: FakeUsers

proc newFakeIdentities(users: FakeUsers): FakeIdentities =
  FakeIdentities(rows: @[], users: users)

proc identityStore(f: FakeIdentities): ExternalIdentityStore =
  ExternalIdentityStore(
    byProviderSubject: proc (provider, subject: string):
        Result[ExternalIdentity, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].provider == provider and f.rows[i].subject == subject:
          return ok[ExternalIdentity, AuthStoreError](f.rows[i])
        inc i
      result = err[ExternalIdentity, AuthStoreError](
        authStoreError(aseNotFound)),
    byUser: proc (userPublicId: string):
        Result[seq[ExternalIdentity], AuthStoreError] {.closure.} =
      var found: seq[ExternalIdentity] = @[]
      var i = 0
      while i < f.rows.len:
        if f.rows[i].userPublicId == userPublicId:
          found.add f.rows[i]
        inc i
      result = ok[seq[ExternalIdentity], AuthStoreError](found),
    link: proc (identity: ExternalIdentity):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].provider == identity.provider and
            f.rows[i].subject == identity.subject:
          return err[bool, AuthStoreError](authStoreError(aseConflict))
        if f.rows[i].userPublicId == identity.userPublicId and
            f.rows[i].provider == identity.provider:
          return err[bool, AuthStoreError](authStoreError(aseConflict))
        inc i
      f.rows.add identity
      result = ok[bool, AuthStoreError](true),
    createWithIdentity: proc (identity: ExternalIdentity; defaultRole: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      let ustore: UserStore = userStore(f.users)
      case ustore.create(identity.userPublicId, identity.email, "")
      of Ok(u):
        var stored = u
        var i = 0
        while i < f.users.rows.len:
          if f.users.rows[i].publicId == u.publicId:
            f.users.rows[i].emailVerified = identity.emailVerified
            stored = f.users.rows[i]
          inc i
        f.rows.add identity
        result = ok[UserRecord, AuthStoreError](stored)
      of Err(e):
        result = err[UserRecord, AuthStoreError](e),
    touch: proc (provider, subject: string; now: int64):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].provider == provider and f.rows[i].subject == subject:
          f.rows[i].lastLoginAt = now
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    unlink: proc (provider, subject: string):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].provider == provider and f.rows[i].subject == subject:
          f.rows.delete(i)
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false))

# ----------------------------------------------------------- fake states --

type FakeStates = ref object
  rows: seq[OAuthState]

proc stateStore(f: FakeStates): OAuthStateStore =
  OAuthStateStore(
    create: proc (s: OAuthState): Result[bool, OAuthStoreError] {.closure.} =
      f.rows.add s
      result = ok[bool, OAuthStoreError](true),
    consume: proc (stateHash: string; now: int64):
        Result[OAuthState, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].stateHash == stateHash:
          if f.rows[i].consumedAt != 0:
            return err[OAuthState, OAuthStoreError](
              oauthStoreError(oseConflict))
          if f.rows[i].expiresAt <= now:
            return err[OAuthState, OAuthStoreError](
              oauthStoreError(oseExpired))
          f.rows[i].consumedAt = now
          return ok[OAuthState, OAuthStoreError](f.rows[i])
        inc i
      result = err[OAuthState, OAuthStoreError](oauthStoreError(oseNotFound)),
    purge: proc (now: int64): Result[int, OAuthStoreError] {.closure.} =
      result = ok[int, OAuthStoreError](0))

# ----------------------------------------------------------- fake device --

type FakeDevices = ref object
  rows: seq[DeviceFlow]

proc deviceStore(f: FakeDevices): DeviceFlowStore =
  DeviceFlowStore(
    create: proc (d: DeviceFlow): Result[bool, OAuthStoreError] {.closure.} =
      f.rows.add d
      result = ok[bool, OAuthStoreError](true),
    byDeviceHash: proc (deviceHash: string):
        Result[DeviceFlow, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == deviceHash:
          return ok[DeviceFlow, OAuthStoreError](f.rows[i])
        inc i
      result = err[DeviceFlow, OAuthStoreError](oauthStoreError(oseNotFound)),
    beginPoll: proc (deviceHash: string; now: int64):
        Result[DeviceFlow, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == deviceHash:
          if f.rows[i].consumedAt != 0:
            return err[DeviceFlow, OAuthStoreError](
              oauthStoreError(oseReused, "consumed"))
          if f.rows[i].expiresAt <= now:
            return err[DeviceFlow, OAuthStoreError](
              oauthStoreError(oseExpired))
          if f.rows[i].lastPollAt != 0 and
              now < f.rows[i].lastPollAt + f.rows[i].interval:
            return err[DeviceFlow, OAuthStoreError](
              oauthStoreError(oseConflict, "too fast"))
          f.rows[i].lastPollAt = now
          return ok[DeviceFlow, OAuthStoreError](f.rows[i])
        inc i
      result = err[DeviceFlow, OAuthStoreError](oauthStoreError(oseNotFound)),
    updateInterval: proc (deviceHash: string; interval: int64; now: int64):
        Result[bool, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == deviceHash:
          f.rows[i].interval = interval
          return ok[bool, OAuthStoreError](true)
        inc i
      result = ok[bool, OAuthStoreError](false),
    complete: proc (deviceHash: string; status: string; now: int64):
        Result[bool, OAuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].deviceHash == deviceHash:
          f.rows[i].status = status
          f.rows[i].consumedAt = now
          return ok[bool, OAuthStoreError](true)
        inc i
      result = ok[bool, OAuthStoreError](false),
    purge: proc (now: int64): Result[int, OAuthStoreError] {.closure.} =
      result = ok[int, OAuthStoreError](0))

# ----------------------------------------------------------- fake crypto --

type FakeBox = ref object
  calls: int

proc secretBox(f: FakeBox): SecretBox =
  SecretBox(
    seal: proc (plaintext, aad: string): Result[string, OAuthError] {.closure.} =
      inc f.calls
      result = ok[string, OAuthError]("sealed:" & aad & ":" & plaintext),
    open: proc (sealed, aad: string): Result[string, OAuthError] {.closure.} =
      inc f.calls
      let prefix = "sealed:" & aad & ":"
      if not sealed.startsWith(prefix):
        return err[string, OAuthError](oauthError(oeInternal, "bad box"))
      result = ok[string, OAuthError](sealed[prefix.len ..< sealed.len]))

# ------------------------------------------------------- fake transport ---

type FakeTransport = ref object
  codeResult: Result[TokenSet, OAuthError]
  profileResult: Result[OAuthProfile, OAuthError]
  deviceResult: Result[ProviderDeviceStart, OAuthError]
  polls: seq[Result[DevicePoll, OAuthError]]
  pollAt: int
  exchangeCalls: int

proc newFakeTransport(): FakeTransport =
  FakeTransport(
    codeResult: ok[TokenSet, OAuthError](TokenSet(accessToken: "provider-token")),
    profileResult: ok[OAuthProfile, OAuthError](OAuthProfile(
      provider: "github", subject: "42", email: "ada@example.com",
      emailVerified: true, login: "ada", avatarUrl: "https://example/avatar")),
    deviceResult: ok[ProviderDeviceStart, OAuthError](ProviderDeviceStart(
      deviceCode: "provider-device", userCode: "ABCD-EFGH",
      verificationUri: "https://example/device", expiresIn: 900, interval: 5)),
    polls: @[], pollAt: 0, exchangeCalls: 0)

proc addPoll(t: FakeTransport; p: DevicePoll) =
  t.polls.add ok[DevicePoll, OAuthError](p)

proc transport(t: FakeTransport): OAuthTransport =
  OAuthTransport(
    exchangeCode: proc (code, verifier: string):
        Result[TokenSet, OAuthError] {.closure.} =
      inc t.exchangeCalls
      if code.len == 0:
        return err[TokenSet, OAuthError](
          oauthError(oeProviderRejected, "code"))
      result = t.codeResult,
    fetchProfile: proc (token: string): Result[OAuthProfile, OAuthError] {.closure.} =
      result = t.profileResult,
    deviceStart: proc (): Result[ProviderDeviceStart, OAuthError] {.closure.} =
      result = t.deviceResult,
    devicePoll: proc (deviceCode: string): Result[DevicePoll, OAuthError] {.closure.} =
      if t.pollAt < t.polls.len:
        result = t.polls[t.pollAt]
        inc t.pollAt
      else:
        result = ok[DevicePoll, OAuthError](DevicePoll(kind: dpPending)))

# ------------------------------------------------------------------ tests --

let users = newFakeUsers()
let idents = newFakeIdentities(users)
let us: UserStore = userStore(users)
let idStore: ExternalIdentityStore = identityStore(idents)

# RFC 7636 Appendix B.
case pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
of Ok(v): eqStr(v, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "PKCE vector")
of Err(e): raiseAssert("pkce: " & $e.kind)

case pkceChallenge("short")
of Ok(_): check(false, "short verifier accepted")
of Err(e): check(e.kind == oePkceInvalid, "short verifier rejected")

# State lifecycle.
let states = FakeStates(rows: @[])
let ss: OAuthStateStore = stateStore(states)
var start = LoginStart()
case beginLogin("github", "/settings", ss, 100, 600)
of Ok(s): start = s
of Err(e): raiseAssert("beginLogin: " & $e.kind)
check(start.state.len == 43, "state length")
check(start.codeChallenge.len == 43, "challenge length")
check(states.rows.len == 1, "state row")
check(states.rows[0].stateHash != start.state, "state stored hashed")
check(states.rows[0].pkceVerifier.len == 43, "verifier stored")

var other = LoginStart()
case beginLogin("gitlab", "/", ss, 100, 600)
of Ok(s): other = s
of Err(e): raiseAssert("begin other: " & $e.kind)
case consumeState(ss, other.state, "github", 101)
of Ok(_): check(false, "provider mismatch accepted")
of Err(e): check(e.kind == oeStateMismatch, "provider mismatch rejected")
case consumeState(ss, start.state, "github", 101)
of Ok(s): eqStr(s.redirectAfter, "/settings", "redirectAfter")
of Err(e): raiseAssert("consume: " & $e.kind)
case consumeState(ss, start.state, "github", 102)
of Ok(_): check(false, "reused state accepted")
of Err(e): check(e.kind == oeStateReused, "reused state rejected")

# Expired state.
var expired = LoginStart()
case beginLogin("github", "/", ss, 200, 10)
of Ok(s): expired = s
of Err(e): raiseAssert("beginLogin expired: " & $e.kind)
case consumeState(ss, expired.state, "github", 300)
of Ok(_): check(false, "expired state accepted")
of Err(e): check(e.kind == oeStateExpired, "expired state rejected")

# finishLogin.
var state = OAuthState(provider: "github", pkceVerifier: "v")
let tr = newFakeTransport()
let ts: OAuthTransport = transport(tr)
case finishLogin(state, "code", ts)
of Ok(p): eqStr(p.subject, "42", "profile subject")
of Err(e): raiseAssert("finishLogin: " & $e.kind)
check(tr.exchangeCalls == 1, "exchange called")

tr.profileResult = ok[OAuthProfile, OAuthError](OAuthProfile(
  provider: "gitlab", subject: "42"))
case finishLogin(state, "code", ts)
of Ok(_): check(false, "provider mismatch profile accepted")
of Err(e): check(e.kind == oeProviderRejected, "profile provider mismatch")

# Account resolution: new account.
case resolveAccount(OAuthProfile(provider: "github", subject: "42",
                                 email: "Ada@Example.COM", emailVerified: true,
                                 login: "ada"), us, idStore, "user", 500)
of Ok(r):
  check(r.kind == rkCreated, "new account created")
  check(r.user.publicId.startsWith("usr_"), "new account public id")
  check(r.user.email == "ada@example.com", "new account email normalized")
  check(r.user.emailVerified, "new account verified")
  check(r.user.passwordHash.len == 0, "new account passwordless")
  check(idents.rows.len == 1, "identity linked")
of Err(e): raiseAssert("resolve new: " & $e.kind)

# Second login resolves the identity.
case resolveAccount(OAuthProfile(provider: "github", subject: "42",
                                 email: "ada@example.com", emailVerified: true),
                    us, idStore, "user", 600)
of Ok(r):
  check(r.kind == rkLogin, "existing identity login")
  check(r.user.publicId == idents.rows[0].userPublicId, "same user")
of Err(e): raiseAssert("resolve login: " & $e.kind)

# A local account with the same email requires an explicit link.
discard users.addUser("usr_local", "local@example.com", "hash", true)
case resolveAccount(OAuthProfile(provider: "github", subject: "99",
                                 email: "LOCAL@example.com", emailVerified: true),
                    us, idStore, "user", 700)
of Ok(r):
  check(r.kind == rkLinkRequired, "local email requires link")
  check(r.user.publicId == "usr_local", "link target")
of Err(e): raiseAssert("resolve link: " & $e.kind)

# Missing email idStore not a new account.
case resolveAccount(OAuthProfile(provider: "github", subject: "100"),
                    us, idStore, "user", 800)
of Ok(_): check(false, "missing email accepted")
of Err(e): check(e.kind == oeEmailMissing, "missing email rejected")

# Explicit link.
case linkIdentity(OAuthProfile(provider: "gitlab", subject: "g1",
                               email: "local@example.com", emailVerified: true),
                  "usr_local", us, idStore, 900)
of Ok(id): eqStr(id.provider, "gitlab", "linked provider")
of Err(e): raiseAssert("link: " & $e.kind)
case linkIdentity(OAuthProfile(provider: "gitlab", subject: "g1"), "usr_local",
                  us, idStore, 901)
of Ok(id): eqStr(id.provider, "gitlab", "idempotent link")
of Err(e): raiseAssert("idempotent link: " & $e.kind)
discard users.addUser("usr_other", "other@example.com", "hash", true)
case linkIdentity(OAuthProfile(provider: "github", subject: "99",
                               email: "other@example.com"), "usr_local",
                  us, idStore, 902)
of Ok(_): check(false, "email conflict link accepted")
of Err(e): check(e.kind == oeEmailConflict, "email conflict rejected")

# Unlink last credential of a passwordless account.
case unlinkIdentity("github", "42", idents.rows[0].userPublicId, us, idStore)
of Ok(_): check(false, "last credential unlinked")
of Err(e): check(e.kind == oeLastCredential, "last credential rejected")
# Add a second identity and unlink one.
let adaId: string = idents.rows[0].userPublicId
case linkIdentity(OAuthProfile(provider: "gitlab", subject: "g2",
                               email: "ada@example.com", emailVerified: true),
                  adaId, us, idStore, 1000)
of Ok(_): discard
of Err(e): raiseAssert("second link: " & $e.kind)
case unlinkIdentity("github", "42", adaId, us, idStore)
of Ok(found): check(found, "unlink with another credential")
of Err(e): raiseAssert("unlink: " & $e.kind)
# A user cannot unlink an identity owned by someone else.
case unlinkIdentity("gitlab", "g2", "usr_local", us, idStore)
of Ok(_): check(false, "foreign identity unlinked")
of Err(e): check(e.kind == oeIdentityConflict, "foreign identity rejected")
# A user cannot link an identity already owned by someone else either.
case linkIdentity(OAuthProfile(provider: "gitlab", subject: "g2"),
                  "usr_local", us, idStore, 1100)
of Ok(_): check(false, "foreign identity linked")
of Err(e): check(e.kind == oeIdentityConflict, "foreign link rejected")

# Link mode needs a user.
case beginLogin("github", "/", ss, 1200, 600, mode = "link")
of Ok(_): check(false, "link mode without user accepted")
of Err(e): check(e.kind == oeStateInvalid, "link mode without user rejected")
# The core rejects an external redirect even if a caller forgets the route
# check.
case beginLogin("github", "//evil.com", ss, 1300, 600)
of Ok(_): check(false, "external redirect accepted")
of Err(e): check(e.kind == oeStateInvalid, "external redirect rejected")

# Device flow.
let flows = FakeDevices(rows: @[])
let ds: DeviceFlowStore = deviceStore(flows)
let box = FakeBox(calls: 0)
let bs: SecretBox = secretBox(box)
var dstart = DeviceStartPublic()
case beginDevice("github", ts, ds, bs, 2000, 900)
of Ok(d): dstart = d
of Err(e): raiseAssert("beginDevice: " & $e.kind)
check(dstart.userCode == "ABCD-EFGH", "device user code")
check(dstart.deviceCode.len == 43, "device handle")
check(flows.rows.len == 1, "device row")
check(flows.rows[0].providerDeviceCode != "provider-device", "device secret sealed")
check(box.calls == 1, "sealed once")

tr.addPoll(DevicePoll(kind: dpPending))
case pollDevice(dstart.deviceCode, ds, ts, bs, us, idStore, "user", 2001)
of Ok(r): check(r.kind == dpPending, "device pending")
of Err(e): raiseAssert("poll pending: " & $e.kind)
# Too fast: the fake store enforces lastPollAt + interval.
case pollDevice(dstart.deviceCode, ds, ts, bs, us, idStore, "user", 2002)
of Ok(_): check(false, "fast poll accepted")
of Err(e): check(e.kind == oeRateLimited, "fast poll rejected")

tr.addPoll(DevicePoll(kind: dpSlowDown))
case pollDevice(dstart.deviceCode, ds, ts, bs, us, idStore, "user", 2010)
of Ok(r):
  check(r.kind == dpSlowDown, "device slow down")
  check(r.interval == 10, "slow down interval")
of Err(e): raiseAssert("poll slow: " & $e.kind)

# Authorized with a new identity.
tr.addPoll(DevicePoll(kind: dpAuthorized,
                      token: TokenSet(accessToken: "provider-token")))
tr.profileResult = ok[OAuthProfile, OAuthError](OAuthProfile(
  provider: "github", subject: "dev-1", email: "dev@example.com",
  emailVerified: true, login: "dev"))
case pollDevice(dstart.deviceCode, ds, ts, bs, us, idStore, "user", 2020)
of Ok(r):
  check(r.kind == dpAuthorized, "device authorized")
  check(r.resolution.kind == rkCreated, "device created account")
  check(r.profile.subject == "dev-1", "device profile")
of Err(e): raiseAssert("poll authorized: " & $e.kind)
case pollDevice(dstart.deviceCode, ds, ts, bs, us, idStore, "user", 2030)
of Ok(_): check(false, "consumed device accepted")
of Err(e): check(e.kind == oeStateReused, "consumed device rejected")

# Denied and expired are terminal but not store errors.
var denied = DeviceStartPublic()
case beginDevice("github", ts, ds, bs, 3000, 900)
of Ok(d): denied = d
of Err(e): raiseAssert("begin denied: " & $e.kind)
tr.addPoll(DevicePoll(kind: dpDenied))
case pollDevice(denied.deviceCode, ds, ts, bs, us, idStore, "user", 3001)
of Ok(r): check(r.kind == dpDenied, "device denied")
of Err(e): raiseAssert("poll denied: " & $e.kind)

# Redirect safety.
check(safeLocalPath("/settings"), "local path")
check(safeLocalPath("/settings/users", @["/settings"]), "allowlist prefix")
check(safeLocalPath("/anything", @["/"]), "root allowlist")
check(safeLocalPath("/settings/users", @["/settings/"]), "trailing slash prefix")
check(not safeLocalPath("//evil.com", @["/"]), "root allowlist still local")
check(not safeLocalPath("//evil.com"), "protocol relative")
check(not safeLocalPath("/\\evil.com"), "backslash")
check(not safeLocalPath("https://evil.com"), "absolute")
check(not safeLocalPath("/../etc"), "dot dot still local but conservative")
check(not safeLocalPath("/%2f%2fevil.com"), "encoded protocol relative")
check(not safeLocalPath("/a/%2e%2e/b"), "encoded dot dot")
check(not safeLocalPath("/ok%00"), "control character")
check(not safeLocalPath("/other", @["/settings"]), "outside allowlist")

echo "ok: " & $checks & " checks"