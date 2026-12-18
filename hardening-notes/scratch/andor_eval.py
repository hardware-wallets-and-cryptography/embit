"""andor(X,pk(B),pk(C)) and and_n(X,pk(B)) in wsh() for many first arguments X.

Usage: PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/andor_eval.py OUT
Run in both trees and diff; each line is X, its type and properties (from the
fixed tree's rules, which don't change them), and both results.
"""

import sys
from binascii import hexlify

from embit import ec
from embit.descriptor import Descriptor
from embit.descriptor.miniscript import Miniscript

K = [
    hexlify(ec.PrivateKey(bytes([i + 1]) * 32).get_public_key().sec()).decode()
    for i in range(6)
]
H = "00" * 32
H20 = "00" * 20
LEAVES = [
    "0",
    "1",
    "pk(%s)" % K[0],
    "pkh(%s)" % K[0],
    "older(1)",
    "after(1)",
    "sha256(%s)" % H,
    "hash256(%s)" % H,
    "ripemd160(%s)" % H20,
    "hash160(%s)" % H20,
    "multi(1,%s,%s)" % (K[0], K[1]),
]
WRAPPED = []
for leaf in LEAVES:
    for w in ("", "v:", "s:", "a:", "n:", "d:v:", "j:", "l:", "u:", "t:", "c:"):
        WRAPPED.append(w + leaf)
COMBOS = [
    "andor(pk(%s),older(1),pk(%s))" % (K[0], K[1]),
    "andor(pk(%s),pk(%s),pk(%s))" % (K[0], K[1], K[2]),
    "and_v(v:pk(%s),pk(%s))" % (K[0], K[1]),
    "and_v(v:pk(%s),older(1))" % K[0],
    "and_b(pk(%s),s:pk(%s))" % (K[0], K[1]),
    "and_n(pk(%s),older(1))" % K[0],
    "or_b(pk(%s),s:pk(%s))" % (K[0], K[1]),
    "or_d(pk(%s),pk(%s))" % (K[0], K[1]),
    "or_d(pk(%s),older(1))" % K[0],
    "or_i(pk(%s),pk(%s))" % (K[0], K[1]),
    "or_i(older(1),pk(%s))" % K[0],
    "or_i(0,pk(%s))" % K[0],
    "thresh(1,pk(%s),s:pk(%s))" % (K[0], K[1]),
]
out = []
for x in WRAPPED + COMBOS:
    try:
        m = Miniscript.from_string(x)
        m.verify()
        info = "%s %s" % (m.type, "".join(sorted(m.properties)))
    except Exception as e:
        out.append("%s | X invalid %s" % (x[:40], type(e).__name__))
        continue
    res = []
    for ms in (
        "andor(%s,pk(%s),pk(%s))" % (x, K[4], K[5]),
        "and_n(%s,pk(%s))" % (x, K[4]),
    ):
        try:
            Descriptor.from_string("wsh(%s)" % ms)
            res.append("ok")
        except Exception as e:
            res.append("ERR %s" % type(e).__name__)
    out.append("%s | %s | %s" % (x[:40], info, " ; ".join(res)))
open(sys.argv[1], "w").write("\n".join(out) + "\n")
print(len(out), "first arguments")
