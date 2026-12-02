"""S8: the MicroPython 1.12 facts that S8's commit bodies and test changes rely
on. No embit import; run with each 1.12 build and compare:

cd /tmp && <repo>/hardening-notes/embit-hardening/mp112/bin/micropython mp_facts.py
cd /tmp && <repo>/hardening-notes/embit-hardening/mp112/bin/micropython-stock \
    mp_facts.py

Variable annotations and f-strings are syntax errors on 1.12, so they can't be
probed in this file: compile a file containing `x: int = 1` or f"{x}" with
mp112/bin/mpy-cross to see the SyntaxError.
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
