import sys, pickle
from binascii import hexlify
from collections import Counter
from embit.script import address_to_scriptpubkey

muts = pickle.load(open("hardening-notes/embit-hardening/s4/addr_mutants.pkl", "rb"))
res = []
for m in muts:
    try:
        res.append("ok " + hexlify(address_to_scriptpubkey(m).data).decode())
    except Exception as e:
        res.append("ERR %s %s" % (type(e).__name__, e))
open(sys.argv[1], "w").write("\n".join(res))
print(
    Counter(
        r.split()[0] + (" " + r.split()[1] if r.startswith("ERR") else "") for r in res
    )
)
