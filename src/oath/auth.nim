## oath/auth — credential authentication and opaque refresh rotation.
##
## No HTTP, no cookies, no sessions, no SQL. Callers pass stores, a hasher and
## a clock, and get principals and tokens back.

import std/[result, strutils]
import aegis
import ./[errors, password, ids, store]

type
  IssuedRefresh* = object
    token*: string
    familyId*: string
    expiresAt*: int64

  RotatedRefresh* = object
    principal*: Principal
    token*: string
    familyId*: string
    expiresAt*: int64

proc normalizeEmail*(email: string): string =
  ## Emails are compared lowercase. SQLite's UNIQUE is case-sensitive, so
  ## the adapter and the lookup must agree on this form.
  result = toLowerAscii(strip(email))

proc isValidEmail*(email: string): bool =
  let at = email.find('@')
  if at <= 0 or at == email.len - 1: return false
  if email.find('@', at + 1) >= 0: return false
  if email.find(' ') >= 0: return false
  result = true

proc principalOf*(u: UserRecord): Principal =
  ## The identity part of a user record. Roles are loaded by the HTTP layer
  ## from the grant store; oath does not know them.
  result = newPrincipal(u.publicId)
  result.authVersion = u.authVersion

proc registerAccount*(users: UserStore; email, password: string;
                      hasher: PasswordHasher):
    Result[UserRecord, AuthError] =
  let normalized = normalizeEmail(email)
  if not isValidEmail(normalized):
    return err(authError(aeInvalidEmail))
  if password.len < minPasswordBytes:
    return err(authError(aeWeakPassword, "password is too short"))
  if password.len > maxPasswordBytes:
    return err(authError(aeWeakPassword, "password is too long"))
  var encoded = ""
  case hasher.hash(password)
  of Ok(h): encoded = h
  of Err(e): return err(e)
  var publicId = ""
  case newPublicId()
  of Ok(id): publicId = id
  of Err(e): return err(e)
  case users.create(publicId, normalized, encoded)
  of Ok(u): result = ok(u)
  of Err(e): result = err(storeFailure(e))

proc authenticate*(users: UserStore; email, password: string;
                   hasher: PasswordHasher):
    Result[Principal, AuthError] =
  ## Verify credentials. An unknown email still pays for a dummy verification
  ## and gets the same generic error as a wrong password.
  let normalized = normalizeEmail(email)
  case users.byEmail(normalized)
  of Ok(u):
    # A passwordless account (future OAuth-only) must not short-circuit into
    # a faster rejection than a real password check.
    if u.passwordHash.len == 0:
      discard hasher.verifyDummy(password)
      return err(authError(aeInvalidCredentials))
    if not hasher.verify(password, u.passwordHash):
      return err(authError(aeInvalidCredentials))
    if u.status != userStatusActive:
      if u.status == userStatusLocked:
        return err(authError(aeAccountLocked))
      return err(authError(aeAccountDisabled))
    # Upgrade the stored hash without treating it as a password change: the
    # version must not move, or the login we are about to issue would be
    # stale. A failed upgrade keeps the old (still valid) hash.
    if hasher.needsRehash(u.passwordHash):
      case hasher.hash(password)
      of Ok(nextHash):
        discard users.updatePasswordHash(u.publicId, nextHash)
      of Err(_):
        discard
    result = ok(principalOf(u))
  of Err(e):
    if e.kind == aseNotFound:
      discard hasher.verifyDummy(password)
      return err(authError(aeInvalidCredentials))
    result = err(storeFailure(e))

proc loadPrincipal*(users: UserStore; publicId: string):
    Result[Principal, AuthError] =
  ## Reload an identity from its public id (session or refresh path) and
  ## re-check that the account is still usable.
  if publicId.len == 0:
    return err(authError(aeTokenInvalid, "empty subject"))
  case users.byPublicId(publicId)
  of Ok(u):
    if u.status != userStatusActive:
      if u.status == userStatusLocked:
        return err(authError(aeAccountLocked))
      return err(authError(aeAccountDisabled))
    result = ok(principalOf(u))
  of Err(e):
    if e.kind == aseNotFound:
      return err(authError(aeUnknownUser))
    result = err(storeFailure(e))

proc startRefresh*(store: RefreshStore; p: Principal;
                   ttlSeconds: int64; now: int64;
                   familyId = ""):
    Result[IssuedRefresh, AuthError] =
  ## Issue the first refresh token of a family. The raw token is returned to
  ## the client once; only its SHA-256 is sent to the store.
  if p.publicId.len == 0:
    return err(authError(aeInvalidCredentials))
  if ttlSeconds <= 0:
    return err(authError(aeInternal, "refresh TTL must be positive"))
  var token = ""
  case newOpaqueToken()
  of Ok(t): token = t
  of Err(e): return err(e)
  var family = familyId
  if family.len == 0:
    case newFamilyId()
    of Ok(f): family = f
    of Err(e): return err(e)
  let rec = RefreshRecord(
    familyId: family,
    userPublicId: p.publicId,
    scope: p.scope,
    tokenHash: hashToken(token),
    createdAt: now,
    expiresAt: now + ttlSeconds)
  case store.create(rec)
  of Ok(_):
    result = ok(IssuedRefresh(token: token, familyId: family,
                              expiresAt: rec.expiresAt))
  of Err(e):
    result = err(storeFailure(e))

proc rotateRefresh*(store: RefreshStore; users: UserStore;
                    presented: string; ttlSeconds: int64; now: int64):
    Result[RotatedRefresh, AuthError] =
  ## Single-use rotation with reuse detection. Presenting a token that was
  ## already used revokes the whole family: either the client retried
  ## concurrently or the token leaked.
  if presented.len == 0:
    return err(authError(aeRefreshInvalid))
  if ttlSeconds <= 0:
    return err(authError(aeInternal, "refresh TTL must be positive"))
  let presentedHash = hashToken(presented)
  var rec = RefreshRecord()
  case store.find(presentedHash)
  of Ok(r): rec = r
  of Err(e):
    if e.kind == aseNotFound:
      return err(authError(aeRefreshInvalid))
    return err(storeFailure(e))

  if rec.usedAt != 0:
    discard store.revokeFamily(rec.familyId, now)
    return err(authError(aeRefreshReused))
  if rec.revokedAt != 0:
    return err(authError(aeRefreshRevoked))
  if rec.expiresAt <= now:
    discard store.revokeFamily(rec.familyId, now)
    return err(authError(aeRefreshExpired))

  var principal = Principal()
  case loadPrincipal(users, rec.userPublicId)
  of Ok(p):
    principal = p
    principal.scope = rec.scope
  of Err(e):
    discard store.revokeFamily(rec.familyId, now)
    return err(e)

  var nextToken = ""
  case newOpaqueToken()
  of Ok(t): nextToken = t
  of Err(e): return err(e)
  let nextHash = hashToken(nextToken)

  # Burn the presented token first. If the insert below fails the user must
  # log in again; that is the fail-closed side and preferable to two live
  # tokens.
  case store.markUsed(rec.id, nextHash, now)
  of Ok(marked):
    if not marked:
      discard store.revokeFamily(rec.familyId, now)
      return err(authError(aeRefreshReused))
  of Err(e): return err(storeFailure(e))

  let next = RefreshRecord(
    familyId: rec.familyId,
    userPublicId: rec.userPublicId,
    scope: rec.scope,
    tokenHash: nextHash,
    createdAt: now,
    expiresAt: now + ttlSeconds)
  case store.create(next)
  of Ok(_):
    result = ok(RotatedRefresh(principal: principal, token: nextToken,
                               familyId: rec.familyId,
                               expiresAt: next.expiresAt))
  of Err(e):
    result = err(storeFailure(e))

proc revokeAllForUser*(store: RefreshStore; userPublicId: string; now: int64):
    Result[int, AuthError] =
  ## Revoke every refresh family of a user. Used by password change/reset and
  ## by "logout all".
  if userPublicId.len == 0: return ok(0)
  case store.revokeAllForUser(userPublicId, now)
  of Ok(n): result = ok(n)
  of Err(e): result = err(storeFailure(e))

proc changePassword*(users: UserStore; refresh: RefreshStore;
                     publicId, currentPassword, newPassword: string;
                     hasher: PasswordHasher; now: int64):
    Result[bool, AuthError] =
  ## Verify the current password, store the new hash, bump the version and
  ## revoke every refresh family. Revocation happens first: if the update
  ## fails the user is logged out, which is the safe side.
  if newPassword.len < minPasswordBytes:
    return err(authError(aeWeakPassword, "password is too short"))
  if newPassword.len > maxPasswordBytes:
    return err(authError(aeWeakPassword, "password is too long"))
  var u = UserRecord()
  case users.byPublicId(publicId)
  of Ok(rec): u = rec
  of Err(e):
    if e.kind == aseNotFound: return err(authError(aeUnknownUser))
    return err(storeFailure(e))
  if u.status != userStatusActive:
    if u.status == userStatusLocked:
      return err(authError(aeAccountLocked))
    return err(authError(aeAccountDisabled))
  if u.passwordHash.len == 0:
    discard hasher.verifyDummy(currentPassword)
    return err(authError(aeInvalidCredentials))
  if not hasher.verify(currentPassword, u.passwordHash):
    return err(authError(aeInvalidCredentials))
  var encoded = ""
  case hasher.hash(newPassword)
  of Ok(h): encoded = h
  of Err(e): return err(e)
  case refresh.revokeAllForUser(publicId, now)
  of Err(e): return err(storeFailure(e))
  of Ok(_): discard
  case users.setPassword(publicId, encoded)
  of Ok(changed):
    if changed: result = ok(true)
    else: result = err(authError(aeUnknownUser))
  of Err(e): result = err(storeFailure(e))

proc revokeRefresh*(store: RefreshStore; presented: string; now: int64):
    Result[bool, AuthError] =
  ## Logout for one device. Idempotent: an unknown token is `ok(false)`.
  if presented.len == 0: return ok(false)
  case store.find(hashToken(presented))
  of Ok(rec):
    case store.revokeFamily(rec.familyId, now)
    of Ok(_): result = ok(true)
    of Err(e): result = err(storeFailure(e))
  of Err(e):
    if e.kind == aseNotFound: result = ok(false)
    else: result = err(storeFailure(e))