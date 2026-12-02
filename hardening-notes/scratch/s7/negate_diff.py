"""S7: ec_privkey_negate() of 2,000 seeded valid secrets on both backends, for
the differential check of the invalid-secret fix. Run in both trees and cmp:

DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib \
PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s7/negate_diff.py OUT
"""

import random
import sys

from embit.util import ctypes_secp256k1 as C
from embit.util import py_secp256k1 as P

n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
rng = random.Random(5)
out = []
for i in range(2000):
    secret = rng.choice([rng.randrange(1, n), 1, 2, n - 1, n - 2]).to_bytes(32, "big")
    out.append(
        C.ec_privkey_negate(secret).hex() + " " + P.ec_privkey_negate(secret).hex()
    )
with open(sys.argv[1], "w") as f:
    f.write("\n".join(out) + "\n")
