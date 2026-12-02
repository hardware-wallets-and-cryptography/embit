"""S6: embit.misc after the TYPE_CHECKING guard: which secp256k1 and const it takes,
urandom, getrandbits, secure_randint. Run on the MicroPython v1.29.0 unix port from outside the repository root (its secp256k1/ C directory
shadows the shim): MICROPYPATH=<repo>/src:<repo>/hardening-notes/scratch/s5-probes/mpshim micropython <this file>.
Compare with the output of CPython (.venv/bin/python <this file>)."""

import os
from embit import misc

print(
    "os.urandom" if hasattr(os, "urandom") else "fallback urandom",
    misc.urandom(4).__class__.__name__,
    len(misc.urandom(4)),
)
print("const", misc.const(5), "TYPE_CHECKING", misc.TYPE_CHECKING)
print("secp256k1", misc.secp256k1.__name__, hasattr(misc.secp256k1, "ec_pubkey_parse"))
print(
    "getrandbits ok",
    0 <= misc.getrandbits(16) < 2**16,
    "randint ok",
    1 <= misc.secure_randint(1, 10) <= 10,
)
