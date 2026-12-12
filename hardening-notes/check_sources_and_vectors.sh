#!/bin/bash
# Check the stored upstream files:
#   1. hardening-notes/sources and tests/tests/data/vectors match their SHA256SUMS
#   2. files present in both folders are identical
#   3. unless --offline: each file equals its upstream file at the pinned commit
# Usage: hardening-notes/check_sources_and_vectors.sh [--offline]
# Exit status: 0 if every check passed, 1 otherwise.
set -u
cd "$(dirname "$0")/.." || exit 1

SRC=hardening-notes/sources
TST=tests/tests/data/vectors
G=https://raw.githubusercontent.com
BIPS=9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39
CORE=4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa
ELEM=3c40bb994720616841715448cb9957ada984c556
MNEM=b57a5ad77a981e743f4167ab2f7927a55c1e82a8
SHAM=4c63da0a50696e58b48f300737c4b540928d134c
SLIP=dea491772f32b78a75c1190f2102037f1964fa81

fail=0
bad() { echo "FAIL: $*"; fail=1; }

# Path in the tests folder -> path in the sources folder.
to_src() {
  case "$1" in
    bitcoin-bips/bip-0340/test-vectors.csv) echo bitcoin-bips/bip-0340-test-vectors.csv ;;
    bitcoin-bips/bip-0341/wallet-test-vectors.json) echo bitcoin-bips/bip-0341-wallet-test-vectors.json ;;
    *) echo "$1" ;;
  esac
}

# Path in the sources folder -> upstream URL.
url() {
  case "$1" in
    bitcoin-bips/bip-0340-test-vectors.csv) echo "$G/bitcoin/bips/$BIPS/bip-0340/test-vectors.csv" ;;
    bitcoin-bips/bip-0341-wallet-test-vectors.json) echo "$G/bitcoin/bips/$BIPS/bip-0341/wallet-test-vectors.json" ;;
    bitcoin-bips/*) echo "$G/bitcoin/bips/$BIPS/${1#bitcoin-bips/}" ;;
    bitcoin-core/consensus.h) echo "$G/bitcoin/bitcoin/$CORE/src/consensus/consensus.h" ;;
    bitcoin-core/tx_verify.cpp) echo "$G/bitcoin/bitcoin/$CORE/src/consensus/tx_verify.cpp" ;;
    bitcoin-core/descriptor.cpp | bitcoin-core/interpreter.cpp | bitcoin-core/interpreter.h | bitcoin-core/miniscript.h | bitcoin-core/script.h)
      echo "$G/bitcoin/bitcoin/$CORE/src/script/${1#bitcoin-core/}" ;;
    bitcoin-core/key_io.cpp | bitcoin-core/psbt.cpp | bitcoin-core/psbt.h | bitcoin-core/serialize.h)
      echo "$G/bitcoin/bitcoin/$CORE/src/${1#bitcoin-core/}" ;;
    bitcoin-core/policy.h) echo "$G/bitcoin/bitcoin/$CORE/src/policy/policy.h" ;;
    bitcoin-core/transaction.h) echo "$G/bitcoin/bitcoin/$CORE/src/primitives/transaction.h" ;;
    bitcoin-core/sighash.json | bitcoin-core/tx_valid.json)
      echo "$G/bitcoin/bitcoin/$CORE/src/test/data/${1#bitcoin-core/}" ;;
    elements/*) echo "$G/ElementsProject/elements/$ELEM/src/primitives/${1#elements/}" ;;
    python-mnemonic/mnemonic.py) echo "$G/trezor/python-mnemonic/$MNEM/src/mnemonic/mnemonic.py" ;;
    python-mnemonic/vectors.json) echo "$G/trezor/python-mnemonic/$MNEM/vectors.json" ;;
    python-shamir-mnemonic/vectors.json) echo "$G/trezor/python-shamir-mnemonic/$SHAM/vectors.json" ;;
    satoshilabs-slips/slip-0039.md) echo "$G/satoshilabs/slips/$SLIP/slip-0039.md" ;;
    *) return 1 ;;
  esac
}

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

echo "== 1. local checksums"
for d in "$SRC" "$TST"; do
  if out=$(cd "$d" && shasum -a 256 -c SHA256SUMS 2>&1); then
    echo "ok: $d ($(echo "$out" | grep -c ': OK$') files)"
  else
    bad "$d"; echo "$out" | grep -v ': OK$'
  fi
done

echo "== 2. same file in both folders"
n=0
while read -r h f; do
  s=$(to_src "$f")
  if [ ! -f "$SRC/$s" ]; then bad "$f has no copy at $SRC/$s"; continue; fi
  n=$((n + 1))
  [ -f "$TST/$f" ] && [ "$(sha "$TST/$f")" = "$(sha "$SRC/$s")" ] || bad "$TST/$f differs from $SRC/$s"
done < <(sed 's/  */ /' "$TST/SHA256SUMS")
echo "compared $n files"

if [ "${1:-}" = "--offline" ]; then
  echo "== 3. upstream: skipped (--offline)"
else
  echo "== 3. upstream at the pinned commits"
  tmp=$(mktemp -d) || exit 1
  trap 'rm -rf "$tmp"' EXIT
  n=0
  while read -r h f; do
    u=$(url "$f") || { bad "no URL rule for $f"; continue; }
    if ! curl -sSfL -o "$tmp/f" "$u"; then bad "download failed: $u"; continue; fi
    n=$((n + 1))
    [ "$h" = "$(sha "$tmp/f")" ] || bad "$SRC/$f differs from $u"
  done < <(sed 's/  */ /' "$SRC/SHA256SUMS")
  # The tests folder files map to the same URLs through the sources path.
  while read -r h f; do
    u=$(url "$(to_src "$f")") || { bad "no URL rule for $f"; continue; }
    if ! curl -sSfL -o "$tmp/f" "$u"; then bad "download failed: $u"; continue; fi
    n=$((n + 1))
    [ "$h" = "$(sha "$tmp/f")" ] || bad "$TST/$f differs from $u"
  done < <(sed 's/  */ /' "$TST/SHA256SUMS")
  echo "downloaded and compared $n files"
fi

if [ "$fail" = 0 ]; then echo "ALL OK"; else echo "FAILED"; fi
exit "$fail"
