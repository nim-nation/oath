import std/[syncio, assertions, result, strutils]
import aegis
import jot
import sigil
import oath

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

type
  FakeUsers = ref object
    rows: seq[UserRecord]
    nextId: int64

  FakeRefresh = ref object
    rows: seq[RefreshRecord]
    nextId: int64

proc newFakeUsers(): FakeUsers =
  FakeUsers(rows: @[], nextId: 0)

proc userStore(f: FakeUsers): UserStore =
  UserStore(
    byEmail: proc (email: string): Result[UserRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].email == email:
          return ok[UserRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[UserRecord, AuthStoreError](
        authStoreError(aseNotFound)),
    byPublicId: proc (publicId: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          return ok[UserRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[UserRecord, AuthStoreError](
        authStoreError(aseNotFound)),
    create: proc (publicId, email, passwordHash: string):
        Result[UserRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].email == email:
          return err[UserRecord, AuthStoreError](
            authStoreError(aseConflict, email))
        inc i
      inc f.nextId
      let row = UserRecord(id: f.nextId, publicId: publicId, email: email,
                           passwordHash: passwordHash,
                           status: userStatusActive, emailVerified: false,
                           authVersion: 1)
      f.rows.add row
      result = ok[UserRecord, AuthStoreError](row),
    setPassword: proc (publicId, passwordHash: string):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          f.rows[i].passwordHash = passwordHash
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
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          f.rows[i].status = status
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    bumpAuthVersion: proc (publicId: string):
        Result[int64, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].publicId == publicId:
          inc f.rows[i].authVersion
          return ok[int64, AuthStoreError](f.rows[i].authVersion)
        inc i
      result = err[int64, AuthStoreError](authStoreError(aseNotFound)))

proc refreshStore(f: FakeRefresh): RefreshStore =
  RefreshStore(
    create: proc (r: RefreshRecord): Result[bool, AuthStoreError] {.closure.} =
      inc f.nextId
      var row = r
      row.id = f.nextId
      f.rows.add row
      result = ok[bool, AuthStoreError](true),
    find: proc (tokenHash: string):
        Result[RefreshRecord, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].tokenHash == tokenHash:
          return ok[RefreshRecord, AuthStoreError](f.rows[i])
        inc i
      result = err[RefreshRecord, AuthStoreError](
        authStoreError(aseNotFound)),
    markUsed: proc (id: int64; replacedBy: string; now: int64):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].id == id:
          if f.rows[i].usedAt != 0:
            return ok[bool, AuthStoreError](false)
          f.rows[i].usedAt = now
          f.rows[i].replacedBy = replacedBy
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    revokeFamily: proc (familyId: string; now: int64):
        Result[int, AuthStoreError] {.closure.} =
      var n = 0
      var i = 0
      while i < f.rows.len:
        if f.rows[i].familyId == familyId and f.rows[i].revokedAt == 0:
          f.rows[i].revokedAt = now
          inc n
        inc i
      result = ok[int, AuthStoreError](n),
    revokeAllForUser: proc (userPublicId: string; now: int64):
        Result[int, AuthStoreError] {.closure.} =
      var n = 0
      var i = 0
      while i < f.rows.len:
        if f.rows[i].userPublicId == userPublicId and
           f.rows[i].revokedAt == 0:
          f.rows[i].revokedAt = now
          inc n
        inc i
      result = ok[int, AuthStoreError](n),
    revokeToken: proc (tokenHash: string; now: int64):
        Result[bool, AuthStoreError] {.closure.} =
      var i = 0
      while i < f.rows.len:
        if f.rows[i].tokenHash == tokenHash:
          f.rows[i].revokedAt = now
          return ok[bool, AuthStoreError](true)
        inc i
      result = ok[bool, AuthStoreError](false),
    purge: proc (nowUnix: int64): Result[int, AuthStoreError] {.closure.} =
      result = ok[int, AuthStoreError](0))

let cfg = PasswordConfig(iterations: 1000, saltLen: 16, keyLen: 32)
var hasher = PasswordHasher()
case newPasswordHasher(cfg)
of Ok(h): hasher = h
of Err(e): raiseAssert("hasher: " & $e.kind)

let fake = newFakeUsers()
let users = userStore(fake)

# Registration.
case registerAccount(users, " Ada@Example.COM ", "correct horse", hasher)
of Ok(u):
  check(u.email == "ada@example.com", "email normalized")
  check(u.publicId.startsWith("usr_"), "public id assigned")
  check(u.status == userStatusActive, "active by default")
of Err(e): raiseAssert("register: " & $e.kind)

case registerAccount(users, "ada@example.com", "another one", hasher)
of Ok(_): check(false, "duplicate email accepted")
of Err(e): check(e.kind == aeEmailTaken, "duplicate email rejected")

case registerAccount(users, "bad", "correct horse", hasher)
of Ok(_): check(false, "invalid email accepted")
of Err(e): check(e.kind == aeInvalidEmail, "invalid email rejected")

case registerAccount(users, "short@example.com", "short", hasher)
of Ok(_): check(false, "short password accepted")
of Err(e): check(e.kind == aeWeakPassword, "short password rejected")

# Authentication.
case authenticate(users, "ADA@example.com", "correct horse", hasher)
of Ok(p):
  check(p.publicId.startsWith("usr_"), "principal public id")
  check(p.authVersion == 1, "auth version")
  check(p.roles.len == 0, "oath does not load roles")
of Err(e): raiseAssert("authenticate: " & $e.kind)

# A stronger hasher upgrades the stored hash on login, without bumping the
# account version.
case newPasswordHasher(PasswordConfig(iterations: 2000, saltLen: 16, keyLen: 32))
of Ok(stronger):
  case authenticate(users, "ada@example.com", "correct horse", stronger)
  of Ok(p2):
    check(p2.authVersion == 1, "rehash keeps auth version")
    check(not stronger.needsRehash(fake.rows[0].passwordHash),
          "login rehashed the password")
  of Err(e): raiseAssert("rehash login: " & $e.kind)
of Err(e): raiseAssert("stronger hasher: " & $e.kind)

case authenticate(users, "ada@example.com", "wrong", hasher)
of Ok(_): check(false, "wrong password accepted")
of Err(e): check(e.kind == aeInvalidCredentials, "wrong password rejected")

case authenticate(users, "ghost@example.com", "whatever", hasher)
of Ok(_): check(false, "unknown email accepted")
of Err(e): check(e.kind == aeInvalidCredentials, "unknown email generic")

fake.rows[0].status = userStatusDisabled
case authenticate(users, "ada@example.com", "correct horse", hasher)
of Ok(_): check(false, "disabled user accepted")
of Err(e): check(e.kind == aeAccountDisabled, "disabled user rejected")
fake.rows[0].status = userStatusLocked
case authenticate(users, "ada@example.com", "correct horse", hasher)
of Ok(_): check(false, "locked user accepted")
of Err(e): check(e.kind == aeAccountLocked, "locked user rejected")
fake.rows[0].status = userStatusActive

case loadPrincipal(users, fake.rows[0].publicId)
of Ok(p): check(p.publicId == fake.rows[0].publicId, "load principal")
of Err(e): raiseAssert("load: " & $e.kind)

case loadPrincipal(users, "usr_missing")
of Ok(_): check(false, "missing principal accepted")
of Err(e): check(e.kind == aeUnknownUser, "missing principal rejected")

# Refresh rotation.
let fakeRefresh = FakeRefresh(rows: @[], nextId: 0)
let refresh = refreshStore(fakeRefresh)
var p = newPrincipal(fake.rows[0].publicId)
p.scope = "org:1"

var first = IssuedRefresh()
case startRefresh(refresh, p, 100, 1000)
of Ok(r):
  first = r
  check(r.token.len == 43, "refresh token length")
  check(fakeRefresh.rows.len == 1, "refresh persisted")
  check(fakeRefresh.rows[0].tokenHash == hashToken(r.token), "hash at rest")
of Err(e): raiseAssert("startRefresh: " & $e.kind)

var second = RotatedRefresh()
case rotateRefresh(refresh, users, first.token, 100, 1001)
of Ok(r):
  second = r
  check(r.principal.publicId == p.publicId, "rotation principal")
  check(r.principal.scope == "org:1", "rotation keeps scope")
  check(r.token != first.token, "rotation rotates")
  check(fakeRefresh.rows[0].usedAt != 0, "old marked used")
  check(fakeRefresh.rows[0].replacedBy == hashToken(r.token), "replaced_by")
of Err(e): raiseAssert("rotate: " & $e.kind)

# Reuse of the first token revokes the family.
case rotateRefresh(refresh, users, first.token, 100, 1002)
of Ok(_): check(false, "reuse accepted")
of Err(e): check(e.kind == aeRefreshReused, "reuse detected")

case rotateRefresh(refresh, users, second.token, 100, 1003)
of Ok(_): check(false, "revoked family accepted")
of Err(e): check(e.kind == aeRefreshRevoked, "revoked family rejected")

# Expiry.
let fakeExp = FakeRefresh(rows: @[], nextId: 0)
let expStore = refreshStore(fakeExp)
var expToken = IssuedRefresh()
case startRefresh(expStore, p, 10, 2000)
of Ok(r): expToken = r
of Err(e): raiseAssert("start expiry: " & $e.kind)
case rotateRefresh(expStore, users, expToken.token, 10, 2011)
of Ok(_): check(false, "expired refresh accepted")
of Err(e): check(e.kind == aeRefreshExpired, "expired refresh rejected")

# Logout revokes the family.
let fakeOut = FakeRefresh(rows: @[], nextId: 0)
let outStore = refreshStore(fakeOut)
var outToken = IssuedRefresh()
case startRefresh(outStore, p, 100, 3000)
of Ok(r): outToken = r
of Err(e): raiseAssert("start logout: " & $e.kind)
case revokeRefresh(outStore, outToken.token, 3001)
of Ok(v): check(v, "logout revoked")
of Err(e): raiseAssert("logout: " & $e.kind)
case rotateRefresh(outStore, users, outToken.token, 100, 3002)
of Ok(_): check(false, "logged out token accepted")
of Err(e): check(e.kind == aeRefreshRevoked, "logged out rejected")

case rotateRefresh(outStore, users, "unknown-token", 100, 3003)
of Ok(_): check(false, "unknown refresh accepted")
of Err(e): check(e.kind == aeRefreshInvalid, "unknown refresh rejected")

# Changing the password revokes every refresh family and bumps the version.
let fakePass = FakeRefresh(rows: @[], nextId: 0)
let passRefresh = refreshStore(fakePass)
var passToken = IssuedRefresh()
case startRefresh(passRefresh, p, 100, 8000)
of Ok(r): passToken = r
of Err(e): raiseAssert("start pass refresh: " & $e.kind)
fake.rows[0].status = userStatusDisabled
case changePassword(users, passRefresh, p.publicId, "correct horse",
                    "new secret", hasher, 8000)
of Ok(_): check(false, "disabled user changed password")
of Err(e): check(e.kind == aeAccountDisabled, "disabled change rejected")
fake.rows[0].status = userStatusActive
case changePassword(users, passRefresh, p.publicId, "wrong", "new secret",
                    hasher, 8001)
of Ok(_): check(false, "wrong current password accepted")
of Err(e): check(e.kind == aeInvalidCredentials, "wrong current password")
case changePassword(users, passRefresh, p.publicId, "correct horse",
                    "new secret", hasher, 8002)
of Ok(v): check(v, "password changed")
of Err(e): raiseAssert("changePassword: " & $e.kind)
case rotateRefresh(passRefresh, users, passToken.token, 100, 8003)
of Ok(_): check(false, "refresh survived password change")
of Err(e): check(e.kind == aeRefreshRevoked, "refresh revoked on password change")
case authenticate(users, "ada@example.com", "new secret", hasher)
of Ok(_): check(true, "new password works")
of Err(e): raiseAssert("new password: " & $e.kind)
case authenticate(users, "ada@example.com", "correct horse", hasher)
of Ok(_): check(false, "old password still works")
of Err(e): check(e.kind == aeInvalidCredentials, "old password rejected")

# Invalid TTLs are configuration errors, not auth failures.
case startRefresh(refresh, p, 0, 9000)
of Ok(_): check(false, "zero refresh TTL accepted")
of Err(e): check(e.kind == aeInternal, "zero refresh TTL rejected")

# Access tokens.
let key = hmacKey("a secret of at least 32 bytes long!!")
let access = accessConfig("example-api", "example-web")
var admin = newPrincipal(fake.rows[0].publicId).withRoles(@["admin", "editor"])
admin.scope = "org:1"
admin.authVersion = 7

var issued = AccessToken()
case signAccess(admin, key, access, 5000)
of Ok(t):
  issued = t
  check(t.expiresAt == 5900, "access expiry")
of Err(e): raiseAssert("signAccess: " & $e.kind)

case verifyAccess(issued.token, key, access, 5001)
of Ok(v):
  check(v.publicId == admin.publicId, "token subject")
  check(v.scope == "org:1", "token scope")
  check(v.authVersion == 7, "token auth version")
  check(v.hasRole("admin"), "token roles")
  check(v.hasRole("editor"), "token roles 2")
of Err(e): raiseAssert("verifyAccess: " & $e.kind)

case verifyAccess(issued.token, key, accessConfig("other", "example-web"), 5001)
of Ok(_): check(false, "wrong issuer accepted")
of Err(e): check(e.kind == aeTokenInvalid, "wrong issuer rejected")

case verifyAccess(issued.token, key, access, 6000)
of Ok(_): check(false, "expired token accepted")
of Err(e): check(e.kind == aeTokenInvalid, "expired token rejected")

case verifyAccess(issued.token & "x", key, access, 5001)
of Ok(_): check(false, "tampered token accepted")
of Err(e): check(e.kind == aeTokenInvalid, "tampered token rejected")

# A signed JWT without our typ claim is not an access token.
let foreign = sign(%*{"sub": "usr_x", "exp": int(6000)}, key, HS256)
case foreign
of Ok(tok):
  case verifyAccess(tok, key, access, 5001)
  of Ok(_): check(false, "foreign JWT accepted")
  of Err(e): check(e.kind == aeTokenInvalid, "foreign JWT rejected")
of Err(e): raiseAssert("foreign sign: " & $e.kind)

echo "ok: " & $checks & " checks"