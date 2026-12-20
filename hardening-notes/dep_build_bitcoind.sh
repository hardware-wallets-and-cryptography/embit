#!/usr/bin/env bash
# Build Bitcoin Core's bitcoind and bitcoin-cli for embit's integration tests
# (tests/integration), into hardening-notes/embit-hardening/bitcoind (git-ignored).
# Run from anywhere in the repository (about 15-30 minutes the first time):
#   bash hardening-notes/dep_build_bitcoind.sh
# Background, version history and what the tests still need:
# hardening-notes/dep_bitcoind.md.
#
# Version: v29.5, pinned by commit. tests/integration/tests/test_psbt.py imports
# keys with importmulti, which needs a legacy (Berkeley DB) wallet; v29 is the
# last release series that can create one. Homebrew no longer ships
# berkeley-db@4, so all libraries come from Bitcoin Core's own depends system,
# which builds BDB 4.8.30, Boost, libevent and SQLite from hash-pinned sources.
#
# Override the version with BITCOIN_TAG and BITCOIN_SHA together (the commit
# from `git ls-remote --tags https://github.com/bitcoin/bitcoin.git`). Releases
# from v30 cannot create or load BDB wallets: set LEGACY_WALLET=0 there. Releases
# before v29 use autotools, not CMake, and won't build with this script.
set -eu
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

TAG=${BITCOIN_TAG:-v29.5}
SHA=${BITCOIN_SHA:-16ca532c8212d691daed14940da0f71f84f7b3fc}
LEGACY_WALLET=${LEGACY_WALLET:-1}
H=$PWD/hardening-notes/embit-hardening/bitcoind
SRC=$H/src-$TAG
BUILD=$H/build-$TAG
JOBS=$(sysctl -n hw.ncpu 2>/dev/null || nproc)

# Tools: depends needs make, curl and patch (macOS command line tools);
# the build itself needs CMake 3.22 or later.
for t in cmake make curl patch git; do
  command -v "$t" >/dev/null || { echo "$t not found (cmake: brew install cmake)"; exit 1; }
done

# Source: a shallow clone of the tag, checked against the pinned commit
mkdir -p "$H"
if [ ! -d "$SRC/.git" ]; then
  git clone -q --depth 1 --branch "$TAG" https://github.com/bitcoin/bitcoin.git "$SRC"
fi
HEAD_SHA=$(git -C "$SRC" rev-parse HEAD)
[ "$HEAD_SHA" = "$SHA" ] || { echo "$SRC is at $HEAD_SHA, not $TAG ($SHA)"; exit 1; }
[ -f "$SRC/CMakeLists.txt" ] || { echo "$TAG has no CMake build (needs v29 or later)"; exit 1; }

# Libraries for this machine: no GUI, QR, ZMQ or USDT; BDB only for legacy wallets
DEPENDS_OPTS="NO_QT=1 NO_QR=1 NO_ZMQ=1 NO_USDT=1"
[ "$LEGACY_WALLET" = 1 ] || DEPENDS_OPTS="$DEPENDS_OPTS NO_BDB=1"
make -C "$SRC/depends" -j "$JOBS" $DEPENDS_OPTS
TOOLCHAINS=$(find "$SRC/depends" -mindepth 2 -maxdepth 2 -name toolchain.cmake)
[ "$(echo "$TOOLCHAINS" | grep -c .)" = 1 ] || { echo "Expected one depends toolchain, found: $TOOLCHAINS"; exit 1; }

# Configure: daemon and CLI only, wallet on; no GUI, tests, bench, ZMQ or
# multiprocess
BDB_FLAG=-DWITH_BDB=OFF
[ "$LEGACY_WALLET" = 1 ] && BDB_FLAG=-DWITH_BDB=ON
cmake -S "$SRC" -B "$BUILD" --toolchain "$TOOLCHAINS" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_DAEMON=ON -DBUILD_CLI=ON \
  -DBUILD_GUI=OFF -DBUILD_TESTS=OFF -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF \
  -DBUILD_TX=OFF -DBUILD_UTIL=OFF -DBUILD_WALLET_TOOL=OFF \
  -DENABLE_WALLET=ON -DWITH_SQLITE=ON "$BDB_FLAG" \
  -DWITH_ZMQ=OFF -DWITH_MULTIPROCESS=OFF
cmake --build "$BUILD" -j "$JOBS" --target bitcoind bitcoin-cli

mkdir -p "$H/bin"
cp "$BUILD/bin/bitcoind" "$BUILD/bin/bitcoin-cli" "$H/bin/"

# The linker signs a local arm64 build ad hoc already; make sure of it, since
# macOS on Apple Silicon kills an unsigned arm64 executable at launch.
for b in bitcoind bitcoin-cli; do
  codesign --verify "$H/bin/$b" 2>/dev/null || codesign --force --sign - "$H/bin/$b"
  codesign --verify --verbose "$H/bin/$b"
done
"$H/bin/bitcoind" -version | head -1
echo "Built into $H/bin. For the integration tests:"
echo "  export PATH=\"$H/bin:\$PATH\""
