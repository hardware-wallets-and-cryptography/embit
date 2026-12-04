"""Like ../desc_eval.py, and also records each parsed descriptor's script.

Usage (from the repository root, once ../desc_gen.py N has written the mutants):
    PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s6/desc_eval_script.py OUT
Run it in both trees and compare the outputs line by line.
"""

import pickle
import sys
from binascii import hexlify
from collections import Counter

from embit.descriptor import Descriptor

muts = pickle.load(open("hardening-notes/embit-hardening/s4/desc_mutants.pkl", "rb"))
res = []
for m in muts:
    try:
        d = Descriptor.from_string(m)
    except Exception as e:
        res.append("ERR %s %s" % (type(e).__name__, str(e)[:60]))
        continue
    line = "ok " + str(d)
    try:
        line += " " + hexlify(d.script_pubkey().serialize()).decode()
    except Exception as e:
        line += " SCRIPT-ERR %s %s" % (type(e).__name__, str(e)[:60])
    res.append(line)
open(sys.argv[1], "w").write("\n".join(r.replace("\n", " ") for r in res))
print(
    Counter(
        r.split()[0] + (" " + r.split()[1] if r.startswith("ERR") else "") for r in res
    )
)
