"""S7: ctypes ecdsa_signature_normalize() on 2,000 seeded signatures (random S,
(n - 1) / 2, (n + 1) / 2, n - 1, 1 and 0), for the differential check of its
argtypes fix. Run in both trees and cmp the outputs:

DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib \
PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s7/normalize_diff.py OUT
"""

import random
import sys

from embit.util import ctypes_secp256k1 as C

n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
rng = random.Random(3)
out = []
for i in range(2000):
    s = rng.choice([rng.randrange(1, n), n // 2, n // 2 + 1, n - 1, 1, 0])
    r = rng.randrange(n)
    sig = r.to_bytes(32, "little") + s.to_bytes(32, "little")
    out.append(C.ecdsa_signature_normalize(sig).hex())
with open(sys.argv[1], "w") as f:
    f.write("\n".join(out) + "\n")
