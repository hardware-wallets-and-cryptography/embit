import sys, pickle

sys.path.insert(0, sys.argv[1])
from embit.psbt import PSBT
from embit.liquid.pset import PSET

muts = pickle.load(open("hardening-notes/embit-hardening/mutants.pkl", "rb"))
for line in map(int, sys.argv[2:]):
    idx = line - 1
    name, cls = ("psbt", PSBT) if idx < 3000 else ("pset", PSET)
    m = muts[name][idx % 3000]
    try:
        cls.parse(m)
        print(line, "ok")
    except Exception as e:
        print(line, type(e).__name__, str(e)[:80])
