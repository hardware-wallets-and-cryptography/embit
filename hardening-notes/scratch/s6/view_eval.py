"""Record what PSBTView's UTXO-dependent calls return or raise per PSBT.

Usage: PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s6/view_eval.py OUT
(after utxo_gen.py). Run it in both trees and compare the outputs.
"""

import pickle
import sys
from io import BytesIO

from embit.bip32 import HDKey
from embit.psbtview import PSBTView

ROOT = HDKey.from_seed(bytes(range(32)))


def show(fn):
    try:
        return repr(fn())[:24]
    except Exception as e:
        return "%s(%s)" % (type(e).__name__, str(e)[:40])


items = pickle.load(open("hardening-notes/embit-hardening/s6/utxo_corpus.pkl", "rb"))
lines = []
for raw in items:
    try:
        PSBTView.view(BytesIO(raw))
    except Exception as e:
        lines.append("ERR %s" % type(e).__name__)
        continue

    def fresh():
        return PSBTView.view(BytesIO(raw))

    lines.append(
        " ; ".join(
            show(fn)
            for fn in (
                lambda: fresh().fee(verify_utxos=False),
                lambda: fresh().fee(),
                lambda: fresh().verify(),
                lambda: fresh().sighash(0),
                lambda: fresh().sign_with(ROOT, BytesIO(), verify_utxos=False),
                lambda: fresh().sign_with(ROOT, BytesIO()),
            )
        )
    )
open(sys.argv[1], "w").write("\n".join(lines))
print(len(lines), "views")
