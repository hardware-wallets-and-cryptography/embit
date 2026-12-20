"""The MicroPython 1.12 facts. No embit import; run with each 1.12 build and compare:

R=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit
B=$R/hardening-notes/embit-hardening/mp112/bin
cd /tmp
$B/micropython       $R/hardening-notes/scratch/mp/mp_facts.py
$B/micropython-stock $R/hardening-notes/scratch/mp/mp_facts.py

By hand (the build is hardening-notes/scratch/mp/build_mp112.sh, about 3 min):

    cd /tmp          # not the repo root: its secp256k1/ C directory shadows
                     # MicroPython's module
    $B/micropython -c 'print(b"ab".hex())'      # one probe, interactively
    $B/micropython                              # REPL
    $B/micropython-stock $R/hardening-notes/scratch/mp/mp_facts.py > stock.txt
    $B/micropython       $R/hardening-notes/scratch/mp/mp_facts.py > usermods.txt
    diff stock.txt usermods.txt

Both builds are 1.12.0. `micropython` is f469-disco's unix build with its
secp256k1, hashlib and hmac usermods; `micropython-stock` is the same checkout
without them. Only the hashlib and hmac lines differ (the heap-free line is
noise): stock has hashlib.sha256 only and no hmac.

Variable annotations and f-strings are syntax errors on 1.12, so they can't be
probed in this file: compile a file containing `x: int = 1` or f"{x}" with
mp112/bin/mpy-cross to see the SyntaxError:

    printf 'x: int = 1\\n' > /tmp/ann.py && $B/mpy-cross /tmp/ann.py

Why each missing thing is missing. MicroPython targets microcontrollers, so
core features are compile-time flags or simply not implemented, to save flash.
Not a choice of this repo's build. Checked against the 1.12 source:

- BytesIO.tell, int.bit_length, bytes.hex: not implemented in 1.12 (no code
  for them in py/ at all). BytesIO.seek(offset, whence) is there.
- bytes[::-1] (step slices): py/objstr.c raises NotImplementedError for any
  step other than 1.
- zip(strict=True): Python 3.10 feature; 1.12 targets about 3.4.
- raise ... from None: exception chaining is not supported. It prints
  "Warning: exception chaining not supported" and raises the outer exception.
- BytesIO.read(32 MB) of 3 bytes: read(n) allocates n bytes up front, so a
  large n is a MemoryError (heap here is 2 MB), not a short read.
- os.urandom: not in this unix port. Hardware ports (f469-disco) provide it.
- random.getrandbits(256): extmod/modurandom.c accepts 1 to 32 bits only (a
  32-bit Yasmarang PRNG); anything else is ValueError. Only getrandbits and
  seed exist (the extra functions are behind a flag that is off).
- unicodedata: the Unicode tables are too big for a small build; not shipped.
- hashlib beyond sha256, and hmac: not in the stock port; added by the
  f469-disco usermods in the `micropython` build.
"""

import gc
import io
import sys


def show(name, fn):
    try:
        print(name, "->", fn())
    except Exception as e:
        print(name, "-> %s: %s" % (type(e).__name__, e))


print(sys.implementation)
gc.collect()
print("heap free", gc.mem_free())
b = io.BytesIO(b"abc")
show("BytesIO.tell", lambda: b.tell())
show("BytesIO.seek(0, 1)", lambda: b.seek(0, 1))
show("BytesIO.read(10**6) of 3 bytes", lambda: len(io.BytesIO(b"abc").read(10**6)))
show("BytesIO.read(32 MB) of 3 bytes", lambda: len(io.BytesIO(b"abc").read(2**25)))
show("bytes step slice", lambda: b"abc"[::-1])
show("int.bit_length", lambda: (5).bit_length())
show("bytes.hex", lambda: b"ab".hex())
show("zip(strict=True)", lambda: list(zip([1], [2], strict=True)))
p = 2**256 - 2**32 - 977
show("pow(8, (p+1)//4, p) squared == 8", lambda: pow(8, (p + 1) // 4, p) ** 2 % p == 8)
# pow(p - 6, (p + 2) // 9, p) returns a wrong cube root or doesn't return; not run


def chained():
    try:
        raise KeyError("inner")
    except KeyError:
        raise ValueError("outer") from None


show("raise ... from None (watch for a warning line above)", chained)
import hashlib  # noqa: E402

show("hashlib", lambda: [a for a in dir(hashlib) if not a.startswith("_")])
show("hashlib.new('ripemd160')", lambda: hashlib.new("ripemd160", b"abc").digest())
show("hashlib.pbkdf2_hmac", lambda: hasattr(hashlib, "pbkdf2_hmac"))
show("import hmac", lambda: __import__("hmac").__name__)
show("import unicodedata", lambda: __import__("unicodedata").__name__)
import os  # noqa: E402

show("os.urandom", lambda: hasattr(os, "urandom"))
import random  # noqa: E402

show("random", lambda: [a for a in dir(random) if not a.startswith("_")])
show("random.getrandbits(256)", lambda: random.getrandbits(256))
from micropython import const  # noqa: E402

show("micropython.const", lambda: const(5))
