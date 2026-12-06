## oath/password — PBKDF2-HMAC-SHA256 with a PHC string.
##
## The hasher owns its configuration and a precomputed dummy hash. Verifying
## an unknown account runs the dummy so the timing does not reveal whether
## the email exists. Comparison is constant time.

import std/[base64, result, strutils]
import std/crypto/[hmac, sha2, sysrand]
import ./errors

type
  PasswordConfig* = object
    iterations*: int
    saltLen*: int
    keyLen*: int

  PasswordHasher* = object
    cfg*: PasswordConfig
    dummy*: string

const
  maxPasswordBytes* = 1024
  minPasswordBytes* = 8
  phcPrefix* = "$pbkdf2-sha256$i="

func defaultPasswordConfig*(): PasswordConfig =
  ## OWASP's current PBKDF2-HMAC-SHA256 guidance.
  PasswordConfig(iterations: 600_000, saltLen: 16, keyLen: 32)

proc toBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = byte(ord(s[i]))

proc digToBytes(d: Sha256Digest): seq[byte] =
  result = newSeq[byte](d.len)
  for i in 0 ..< d.len:
    result[i] = d[i]

proc pbkdf2Sha256*(password, salt: openArray[byte];
                   iterations, keyLen: int): seq[byte] =
  ## RFC 8018 PBKDF2 with HMAC-SHA-256. Exposed for test vectors; normal code
  ## uses a PasswordHasher.
  result = @[]
  if iterations < 1 or keyLen < 1: return
  let hLen = 32
  var counter: uint32 = 1
  while result.len < keyLen:
    var msg = newSeq[byte](salt.len + 4)
    for i in 0 ..< salt.len:
      msg[i] = salt[i]
    msg[salt.len] = byte(((counter shr 24)) and 0xFF'u32)
    msg[salt.len + 1] = byte(((counter shr 16)) and 0xFF'u32)
    msg[salt.len + 2] = byte(((counter shr 8)) and 0xFF'u32)
    msg[salt.len + 3] = byte(counter and 0xFF'u32)
    var u = digToBytes(hmacSha256(password, msg))
    var t = u
    var j = 1
    while j < iterations:
      u = digToBytes(hmacSha256(password, u))
      for k in 0 ..< hLen:
        t[k] = t[k] xor u[k]
      inc j
    var k = 0
    while k < hLen and result.len < keyLen:
      result.add t[k]
      inc k
    inc counter

proc b64NoPad(b: openArray[byte]): string =
  result = encode(b, safe = false)
  while result.len > 0 and result[result.len - 1] == '=':
    result.setLen(result.len - 1)

proc b64Decode(s: string): string =
  var padded = s
  while padded.len mod 4 != 0:
    padded.add '='
  result = decode(padded)

proc parseDec(s: string): int =
  if s.len == 0: return -1
  result = 0
  for c in s:
    if c < '0' or c > '9': return -1
    result = result * 10 + (ord(c) - ord('0'))

proc parsePhc(encoded: string; iterations: var int;
              salt, hash: var string): bool =
  if not startsWith(encoded, phcPrefix): return false
  let rest = encoded[phcPrefix.len ..< encoded.len]
  let parts = rest.split('$')
  if parts.len != 3: return false
  iterations = parseDec(parts[0])
  if iterations < 1 or iterations > 10_000_000: return false
  salt = parts[1]
  hash = parts[2]
  result = salt.len > 0 and hash.len > 0

proc validConfig(cfg: PasswordConfig): bool =
  cfg.iterations >= 1 and cfg.saltLen >= 8 and cfg.keyLen >= 16

proc hashWith(cfg: PasswordConfig; password: string):
    Result[string, AuthError] =
  if password.len > maxPasswordBytes:
    return err(authError(aeWeakPassword, "password is too long"))
  var salt = newSeq[byte](cfg.saltLen)
  if not urandom(salt):
    return err(authError(aeInternal, "the system CSPRNG failed"))
  let derived = pbkdf2Sha256(toBytes(password), salt, cfg.iterations, cfg.keyLen)
  result = ok(phcPrefix & $cfg.iterations & "$" & b64NoPad(salt) & "$" &
              b64NoPad(derived))

proc newPasswordHasher*(cfg = defaultPasswordConfig()):
    Result[PasswordHasher, AuthError] =
  if not validConfig(cfg):
    return err(authError(aeInternal, "invalid password config"))
  case hashWith(cfg, "oath-dummy-password-not-a-real-credential")
  of Ok(dummy):
    result = ok(PasswordHasher(cfg: cfg, dummy: dummy))
  of Err(e):
    result = err(e)

proc hash*(h: PasswordHasher; password: string):
    Result[string, AuthError] =
  hashWith(h.cfg, password)

proc verify*(h: PasswordHasher; password, encoded: string): bool =
  if password.len > maxPasswordBytes: return false
  var iterations = 0
  var salt = ""
  var expected = ""
  if not parsePhc(encoded, iterations, salt, expected): return false
  let saltBytes = toBytes(b64Decode(salt))
  let expectedBytes = toBytes(b64Decode(expected))
  # A malformed base64 payload can decode to empty; empty == empty must never
  # count as a match. Bound the stored sizes so a corrupt row cannot trigger
  # an unbounded derivation.
  if saltBytes.len < 8 or saltBytes.len > 64: return false
  if expectedBytes.len < 16 or expectedBytes.len > 128: return false
  let derived = pbkdf2Sha256(toBytes(password), saltBytes, iterations,
                             expectedBytes.len)
  result = constantTimeEquals(expectedBytes, derived)

proc verifyDummy*(h: PasswordHasher; password: string): bool =
  ## Spend the same work as a real verification without revealing whether the
  ## account exists. The result is intentionally ignored by callers.
  result = h.verify(password, h.dummy)

proc needsRehash*(h: PasswordHasher; encoded: string): bool =
  var iterations = 0
  var salt = ""
  var hash = ""
  if not parsePhc(encoded, iterations, salt, hash): return true
  result = iterations < h.cfg.iterations or
           b64Decode(hash).len != h.cfg.keyLen or
           b64Decode(salt).len != h.cfg.saltLen