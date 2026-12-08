#!/bin/sh
# oath knows sigil and aegis; it never reaches HTTP, DI, SQL or sessions.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d /tmp/oath-check.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/probe.nim" <<'PROBE'
import std/[assertions, result]
import oath
let cfg = PasswordConfig(iterations: 1000, saltLen: 16, keyLen: 32)
case newPasswordHasher(cfg)
of Ok(h):
  case h.hash("secret123")
  of Ok(encoded):
    if not h.verify("secret123", encoded): raiseAssert("verify failed")
  of Err(_): raiseAssert("hash failed")
of Err(_): raiseAssert("hasher failed")
PROBE

cd "$root"
if ! "$nimony" c -p:"$root/src" -p:"$root/deps/aegis/src" \
    -p:"$root/deps/sigil/src" -p:"$root/deps/jot/src" \
    --depfile:"$tmp/dep.nif" "$tmp/probe.nim" >/dev/null 2>&1; then
  echo "oath-layering: FAIL (probe did not compile)"
  exit 1
fi

if grep -Eq 'stratus|vessel|siphon|breeze|anchor|helm|httpclient|httpserver' "$tmp/dep.nif"; then
  echo "oath-layering: FAIL (reaches another layer)"
  grep -E 'stratus|vessel|siphon|breeze|anchor|helm|httpclient|httpserver' "$tmp/dep.nif" | head -20
  exit 1
fi

echo "oath-layering: ok"
# Tests live in run-tests.sh, a separate CI job (test stage).