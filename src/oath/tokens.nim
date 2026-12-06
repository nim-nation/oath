## oath/tokens — access JWT issuance and verification.
##
## The token is a sigil HS256 JWT. It carries the identity and a role
## snapshot; verifying it does not touch the database. Short expiry is the
## revocation mechanism in the MVP.

import std/result
import jot
import jot/[build, dom]
import sigil
import aegis
import ./[errors, ids]

type
  AccessConfig* = object
    issuer*: string
    audience*: string
    ttlSeconds*: int64
    alg*: Alg

  AccessToken* = object
    token*: string
    expiresAt*: int64

func accessConfig*(issuer, audience: string; ttlSeconds = 900;
                   alg = HS256): AccessConfig =
  AccessConfig(issuer: issuer, audience: audience, ttlSeconds: ttlSeconds,
               alg: alg)

proc claimsOf(p: Principal; cfg: AccessConfig; now: int64;
              jti: string): JsonNode =
  let b = initJsonBuilder()
  b.objectStart()
  b.keyStart("iss"); b.put(cfg.issuer); b.keyEnd()
  b.keyStart("aud"); b.put(cfg.audience); b.keyEnd()
  b.keyStart("sub"); b.put(p.publicId); b.keyEnd()
  b.keyStart("iat"); b.put(int(now)); b.keyEnd()
  b.keyStart("exp"); b.put(int(now + cfg.ttlSeconds)); b.keyEnd()
  b.keyStart("jti"); b.put(jti); b.keyEnd()
  b.keyStart("typ"); b.put("access"); b.keyEnd()
  b.keyStart("scope"); b.put(p.scope); b.keyEnd()
  b.keyStart("authv"); b.put(int(p.authVersion)); b.keyEnd()
  b.keyStart("roles")
  b.arrayStart()
  for role in p.roles:
    b.put(role)
  b.arrayEnd()
  b.keyEnd()
  b.objectEnd()
  result = b.finish()

proc signAccess*(p: Principal; key: HmacKey; cfg: AccessConfig;
                 now: int64): Result[AccessToken, AuthError] =
  if p.publicId.len == 0:
    return err(authError(aeInvalidCredentials, "empty subject"))
  if cfg.ttlSeconds <= 0:
    return err(authError(aeInternal, "access TTL must be positive"))
  var jti = ""
  case newOpaqueToken()
  of Ok(t): jti = t
  of Err(e): return err(e)
  case sign(claimsOf(p, cfg, now, jti), key, cfg.alg)
  of Ok(token):
    result = ok(AccessToken(token: token, expiresAt: now + cfg.ttlSeconds))
  of Err(e):
    result = err(authError(
      (if e.kind == jeWeakKey: aeInternal else: aeTokenInvalid), e.message))

proc verifyAccess*(token: string; key: HmacKey; cfg: AccessConfig;
                   now: int64; leeway: int64 = 0):
    Result[Principal, AuthError] =
  ## Verify signature, issuer, audience, expiry and our `typ` claim, then
  ## rebuild the principal. Role claims are a signed snapshot, not client
  ## input: the client cannot change them without the key.
  let opts = VerifyOptions(issuer: cfg.issuer, audience: cfg.audience,
                           leeway: leeway)
  case verifyAt(token, key, cfg.alg, now, opts)
  of Err(e):
    result = err(authError(
      (if e.kind == jeWeakKey: aeInternal else: aeTokenInvalid), e.message))
  of Ok(claims):
    let sub = claims{"sub"}
    if kind(sub) != JString or getStr(sub).len == 0:
      return err(authError(aeTokenInvalid, "missing subject"))
    let typ = claims{"typ"}
    if kind(typ) != JString or getStr(typ) != "access":
      return err(authError(aeTokenInvalid, "not an access token"))
    var p = newPrincipal(getStr(sub))
    let scope = claims{"scope"}
    if kind(scope) == JString:
      p.scope = getStr(scope)
    let authv = claims{"authv"}
    if kind(authv) == JInt:
      p.authVersion = int64(getInt(authv))
    let roles = claims{"roles"}
    if kind(roles) == JArray:
      var rs: seq[string] = @[]
      for el in items(roles):
        if kind(el) == JString:
          rs.add getStr(el)
      p.roles = rs
    result = ok(p)