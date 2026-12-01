import sys, pickle
from collections import Counter
from embit.descriptor import Descriptor

muts = pickle.load(open("hardening-notes/embit-hardening/s4/desc_mutants.pkl", "rb"))
res = []
for m in muts:
    try:
        res.append("ok " + str(Descriptor.from_string(m)))
    except Exception as e:
        res.append("ERR %s %s" % (type(e).__name__, str(e)[:60]))
open(sys.argv[1], "w").write("\n".join(r.replace("\n", " ") for r in res))
print(
    Counter(
        r.split()[0] + (" " + r.split()[1] if r.startswith("ERR") else "") for r in res
    )
)
