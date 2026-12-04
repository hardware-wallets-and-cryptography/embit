"""Record what the UTXO accessors of every parsed PSBT return or raise.

Usage: PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s6/utxo_eval.py OUT
Run it in both trees and compare the outputs line by line.
"""

import pickle
import sys
from binascii import hexlify
from collections import Counter

from embit.psbt import PSBT


def show(fn):
    try:
        v = fn()
    except Exception as e:
        return "%s(%s)" % (type(e).__name__, str(e)[:40])
    if hasattr(v, "serialize"):
        return hexlify(v.serialize()).decode()[:24]
    return repr(v)[:24]


items = pickle.load(open("hardening-notes/embit-hardening/s6/utxo_corpus.pkl", "rb"))
lines = []
for raw in items:
    try:
        p = PSBT.parse(raw)
    except Exception as e:
        lines.append("ERR %s" % type(e).__name__)
        continue
    parts = []
    for i, inp in enumerate(p.inputs):
        parts.append(
            "|".join(
                show(fn)
                for fn in (
                    lambda: inp.utxo,
                    lambda: inp.script_pubkey,
                    lambda: inp.is_taproot,
                    lambda: p.utxo(i),
                )
            )
        )
    parts.append(show(lambda: p.fee(verify_utxos=False)))
    parts.append(show(lambda: p.fee()))
    lines.append("ok " + " ; ".join(parts))
open(sys.argv[1], "w").write("\n".join(lines))
print(
    Counter(
        w
        for line in lines
        for w in line.replace("|", " ").replace(";", " ").split()
        if w.endswith(")") and "(" in w and w[0].isupper()
    ).most_common(8)
)
