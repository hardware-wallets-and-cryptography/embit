"""pedersen_blind_generator_blind_sum() results and PSET.blind() output, for
the differential check of the binding's fixes. Run in both trees and cmp:

DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib \
PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s7/blind_sum_diff.py OUT

Arguments are built fresh for every call: before the first fix the binding
wrote its result over the caller's last blinding factor.
"""

import random
import re
import sys

from embit.ec import PrivateKey
from embit.hashes import tagged_hash
from embit.liquid.pset import PSET
from embit.util import ctypes_secp256k1 as s

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
rng = random.Random(7)
lines = []
for case in range(3000):
    n = rng.randint(2, 12)
    n_inputs = rng.randint(1, n - 1)
    values = [rng.randrange(1 << rng.choice((8, 32, 64))) for _ in range(n)]
    abfs = [rng.randrange(N).to_bytes(32, "big") for _ in range(n)]
    vbfs = [rng.randrange(N).to_bytes(32, "big") for _ in range(n)]
    if case % 10 == 0:
        # a factor of n or more makes libsecp256k1 return 0
        vbfs[rng.randrange(n)] = (N + rng.randrange(1 << 64)).to_bytes(32, "big")
    try:
        res = s.pedersen_blind_generator_blind_sum(values, abfs, vbfs, n_inputs).hex()
    except Exception as e:
        res = "%s: %s" % (type(e).__name__, e)
    lines.append("%d %s" % (case, res))

src = open("tests/tests/test_liquid.py").read()
b64 = re.search(r'def test_blind_unblind.*?b64pset = "([^"]+)"', src, re.S).group(1)
key = PrivateKey.from_string("L2U2zGBgimb2vNee3bTw2y936PDJZXq3p7nMXEWuPP5MmpE1nCfv")
pset = PSET.from_string(b64)
pset.unblind(key)
pset.blind(tagged_hash("liquid/blinding_seed", key.secret))
lines.append("blind " + pset.to_string())

with open(sys.argv[1], "w") as f:
    f.write("\n".join(lines) + "\n")
print(len(lines), "lines,", sum("Error" in x for x in lines), "errors")
