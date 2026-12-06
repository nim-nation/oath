#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
nimony=${NIMONY:-nimony}
cd "$root"
for t in tests/test_*.nim; do
  echo "== $t"
  "$nimony" c -r -p:"$root/../aegis/src" -p:"$root/../sigil/src" \
    -p:"$root/../jot/src" "$t"
done