## oath/ids — public ids and opaque tokens.
##
## `public_id` is text on purpose. Today it is 128 random bits behind a
## `usr_` prefix; when the UUIDv7 package lands, `newPublicId` changes and the
## schema does not. The claim `sub` is always the public id, never the
## autoincrement key.

import std/[base64, result]
import std/crypto/[sha2, sysrand]
import ./errors

proc randomBytes*(n: int): Result[seq[byte], AuthError] =
  if n <= 0:
    return err(authError(aeInternal, "random length must be positive"))
  var b = newSeq[byte](n)
  if not urandom(b):
    return err(authError(aeInternal, "the system CSPRNG failed"))
  result = ok(b)

proc hexLower(d: openArray[byte]): string =
  const chars = "0123456789abcdef"
  result = newString(d.len * 2)
  for i in 0 ..< d.len:
    result[i * 2] = chars[int(d[i]) shr 4]
    result[i * 2 + 1] = chars[int(d[i]) and 0x0F]

proc newPublicId*(): Result[string, AuthError] =
  ## Opaque public identifier for a user. The seam for UUIDv7.
  case randomBytes(16)
  of Ok(b): result = ok("usr_" & encodeUrlSafe(b))
  of Err(e): result = err(e)

proc newOpaqueToken*(): Result[string, AuthError] =
  ## A 256-bit opaque token, URL-safe and unpadded.
  case randomBytes(32)
  of Ok(b): result = ok(encodeUrlSafe(b))
  of Err(e): result = err(e)

proc newFamilyId*(): Result[string, AuthError] =
  case randomBytes(16)
  of Ok(b): result = ok("fam_" & encodeUrlSafe(b))
  of Err(e): result = err(e)

proc hashToken*(token: string): string =
  ## What the database stores for a refresh token. The raw token is never
  ## persisted.
  result = hexLower(sha256(token))