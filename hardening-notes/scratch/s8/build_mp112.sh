#!/usr/bin/env bash
# S8: build MicroPython 1.12 as f469-disco runs it, into
# hardening-notes/embit-hardening/mp112 (git-ignored). Run from the repository
# root: bash hardening-notes/scratch/s8/build_mp112.sh   (about 3 minutes)
#
# f469-disco pins hardware-wallets-and-cryptography/micropython at 6bdf1b6
# (MicroPython 1.12). From that one checkout this builds, in mp112/bin:
#   mpy-cross          the compiler f469-disco freezes embit with (CI's job too)
#   micropython        f469-disco's unix build ("the simulator"): f469-disco's
#                      secp256k1, hashlib and hmac usermods, nothing frozen, so
#                      embit comes from MICROPYPATH; 80 KB stack, 2 MB heap
#   micropython-32k    the same with a 32 KB stack (STM32F469's 16 KB on 32 bits)
#   micropython-stock  the stock unix port, without f469-disco's usermods
#   micropython-stock-32k
# Local changes, in the checkout only: patches/unix-port.patch (drops the LVGL
# root pointers, which need the display usermod and SDL2, and lets
# -DUNIX_STACK_LIMIT set the stack), the usermods without udisplay_f469, scard
# and sdram (embit uses none of them), a frozen manifest with one dummy module,
# and "-include string.h" for uembit.c on current clang.
# MicroPython's makefiles run their generators with $(PYTHON), python3 by default
# (Homebrew's 3.15 on this Mac): every make here gets PYTHON=, the Python 3.10 of
# hardening-notes/embit-hardening/py310 (create it first; README.md, "Interpreters").
set -eu
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
S8=$PWD/hardening-notes/scratch/s8
H=$PWD/hardening-notes/embit-hardening/mp112
PY=$PWD/hardening-notes/embit-hardening/py310/bin/python
[ "$("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])')" = "3.10" ] || { echo "$PY is not Python 3.10"; exit 1; }
F469_SHA=9dd8515aaa0de80cf5d2ae1499de14beb33f863a
MP_SHA=6bdf1b69162b673d48042ccd021f9efa019091fa
mkdir -p "$H/bin"
if [ ! -d "$H/f469-disco" ]; then
  git clone -q https://github.com/hardware-wallets-and-cryptography/f469-disco.git "$H/f469-disco"
fi
D=$H/f469-disco
git -C "$D" checkout -q "$F469_SHA"
git -C "$D" submodule update -q --init micropython
git -C "$D" submodule update -q --init --recursive usermods/secp256k1
[ "$(git -C "$D/micropython" rev-parse HEAD)" = "$MP_SHA" ] || { echo "micropython is not at $MP_SHA"; exit 1; }
if ! git -C "$D/micropython" apply --check -R "$S8/patches/unix-port.patch" 2>/dev/null; then
  git -C "$D/micropython" apply "$S8/patches/unix-port.patch"
fi
mkdir -p "$H/usermods" "$H/frozen"
for m in secp256k1 uhashlib uebmit; do ln -sfn "$D/usermods/$m" "$H/usermods/$m"; done
echo "x = 1" > "$H/frozen/_mp112_dummy.py"
echo "freeze('$H/frozen')" > "$H/manifest.py"
U=$D/micropython/ports/unix
make -s -C "$D/micropython/mpy-cross" -j8 PYTHON="$PY" CFLAGS_EXTRA=-Wno-error
cp "$D/micropython/mpy-cross/mpy-cross" "$H/bin/mpy-cross"
COMMON="MICROPY_PY_FFI=0 MICROPY_PY_BTREE=0 MICROPY_PY_USSL=0 MICROPY_USE_READLINE=1"
SIM="USER_C_MODULES=$H/usermods FROZEN_MANIFEST=$H/manifest.py"
build() {  # build <dir> <prog> <cflags> [make args]
  local dir=$1 prog=$2 cflags=$3; shift 3
  make -s -C "$U" -j8 PYTHON="$PY" $COMMON "$@" BUILD="$dir" PROG="$prog" CFLAGS_EXTRA="-Wno-error $cflags"
  cp "$U/$prog" "$H/bin/$prog"
}
build build-sim micropython "-include string.h" $SIM
build build-sim-32k micropython-32k "-include string.h -DUNIX_STACK_LIMIT=32000" $SIM
build build-stock micropython-stock "" FROZEN_MANIFEST="$H/manifest.py"
build build-stock-32k micropython-stock-32k "-DUNIX_STACK_LIMIT=32000" FROZEN_MANIFEST="$H/manifest.py"
cd /tmp
"$H/bin/micropython" -c "import sys, secp256k1, hashlib, hmac; print('micropython', sys.implementation.version, 'with', [m.__name__ for m in (secp256k1, hashlib, hmac)])"
"$H/bin/micropython-stock" -c "import sys; print('micropython-stock', sys.implementation.version)"
"$H/bin/mpy-cross" --version
