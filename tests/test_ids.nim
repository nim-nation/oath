import std/[syncio, assertions, result, strutils]
import oath

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

let id = newPublicId()
case id
of Ok(v):
  check(v.startsWith("usr_"), "public id prefix")
  check(v.len > 10, "public id length")
of Err(e): raiseAssert("public id: " & $e.kind)

let other = newPublicId()
case other
of Ok(v):
  case id
  of Ok(a): check(a != v, "public ids differ")
  of Err(_): discard
of Err(e): raiseAssert("public id2: " & $e.kind)

case newOpaqueToken()
of Ok(t):
  check(t.len == 43, "32 bytes base64url unpadded")
  check(hashToken(t).len == 64, "sha256 hex length")
  check(hashToken(t) == hashToken(t), "hash deterministic")
  check(hashToken(t) != hashToken("other"), "hash differs")
of Err(e): raiseAssert("token: " & $e.kind)

case newFamilyId()
of Ok(f): check(f.startsWith("fam_"), "family prefix")
of Err(e): raiseAssert("family: " & $e.kind)

case randomBytes(0)
of Ok(_): check(false, "empty random accepted")
of Err(e): check(e.kind == aeInternal, "empty random rejected")

echo "ok: " & $checks & " checks"