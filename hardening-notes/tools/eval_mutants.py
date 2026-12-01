import sys, pickle, hashlib

sys.path.insert(0, sys.argv[1])
from embit.psbt import PSBT
from embit.liquid.pset import PSET

muts = pickle.load(open("hardening-notes/embit-hardening/mutants.pkl", "rb"))
res = []
for name, cls in (("psbt", PSBT), ("pset", PSET)):
    for m in muts[name]:
        if (
            len(m) > 6
            and b"\xfb" in m[:400]
            and any(
                m.find(k) >= 0
                for k in (
                    b"\x01\x04\xff",
                    b"\x01\x05\xff",
                    b"\x01\x04\xfe",
                    b"\x01\x05\xfe",
                )
            )
        ):
            res.append(
                "SKIP-bigcount"
            )  # never run old code with huge declared v2 counts
            continue
        try:
            p = cls.parse(m)
            res.append("ok " + hashlib.sha256(p.serialize()).hexdigest()[:12])
        except Exception as e:
            res.append("ERR " + type(e).__name__)
open(sys.argv[2], "w").write("\n".join(res))
from collections import Counter

print(Counter(r.split()[0] for r in res))
