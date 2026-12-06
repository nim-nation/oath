import std/[syncio, assertions, result, strutils]
import oath

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

proc toBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = byte(ord(s[i]))

proc hex(d: openArray[byte]): string =
  const chars = "0123456789abcdef"
  result = newString(d.len * 2)
  for i in 0 ..< d.len:
    result[i * 2] = chars[int(d[i]) shr 4]
    result[i * 2 + 1] = chars[int(d[i]) and 0x0F]

# Known PBKDF2-HMAC-SHA256 vectors: P="password", S="salt", dkLen=32.
check(hex(pbkdf2Sha256(toBytes("password"), toBytes("salt"), 1, 32)) ==
  "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
  "vector c=1")
check(hex(pbkdf2Sha256(toBytes("password"), toBytes("salt"), 2, 32)) ==
  "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
  "vector c=2")
check(hex(pbkdf2Sha256(toBytes("password"), toBytes("salt"), 4096, 32)) ==
  "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
  "vector c=4096")
check(pbkdf2Sha256(toBytes("x"), toBytes("y"), 0, 32).len == 0, "no work")

let cfg = PasswordConfig(iterations: 1000, saltLen: 16, keyLen: 32)
var hasher = PasswordHasher()
case newPasswordHasher(cfg)
of Err(e): raiseAssert("hasher: " & $e.kind)
of Ok(h): hasher = h

case hasher.hash("correct horse battery staple")
of Err(e): raiseAssert("hash: " & $e.kind)
of Ok(encoded):
  check(encoded.startsWith(phcPrefix), "phc prefix")
  check(hasher.verify("correct horse battery staple", encoded), "verify")
  check(not hasher.verify("wrong", encoded), "wrong rejected")
  check(not hasher.verify("", encoded), "empty rejected")
  check(not hasher.needsRehash(encoded), "same params")
  check(not hasher.verify("x", "not-a-hash"), "malformed rejected")
  check(not hasher.verify("x", "$pbkdf2-sha256$i=1000$c2FsdA$!"),
        "empty decoded hash rejected")
  check(not hasher.verify("x", "$pbkdf2-sha256$i=1000$!$c2FsdA"),
        "empty decoded salt rejected")
  check(not hasher.verify("x", "$pbkdf2-sha256$i=999999999$c2FsdA$aGFzaA"),
        "absurd iteration count rejected")
  check(hasher.needsRehash("not-a-hash"), "malformed needs rehash")

case hasher.hash("another secret")
of Err(e): raiseAssert("hash2: " & $e.kind)
of Ok(encoded):
  let stronger = PasswordConfig(iterations: 2000, saltLen: 16, keyLen: 32)
  case newPasswordHasher(stronger)
  of Ok(h2):
    check(h2.needsRehash(encoded), "weaker params need rehash")
    check(h2.verify("another secret", encoded), "old hash still verifies")
  of Err(e): raiseAssert("hasher2: " & $e.kind)

check(not hasher.verifyDummy("whatever"), "dummy rejects")

case newPasswordHasher(PasswordConfig(iterations: 0, saltLen: 16, keyLen: 32))
of Ok(_): check(false, "invalid config accepted")
of Err(e): check(e.kind == aeInternal, "invalid config rejected")

echo "ok: " & $checks & " checks"