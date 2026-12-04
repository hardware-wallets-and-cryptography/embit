"""Write the PSBT corpus of the fuzz harness plus N seeded mutants.

Usage (from the repository root): .venv/bin/python hardening-notes/scratch/s6/utxo_gen.py N
Writes hardening-notes/embit-hardening/s6/utxo_corpus.pkl for utxo_eval.py.
"""

import pickle
import random
import sys
import unittest  # noqa: F401  the stdlib one, before tests/unittest.py

sys.path.insert(0, "tests")
from tests import test_fuzz as tf  # noqa: E402

mutate, _, _, corpus = tf.TARGETS["psbt"]()
rng = random.Random(2026)
items = list(corpus) + [
    mutate(rng, corpus[i % len(corpus)], corpus) for i in range(int(sys.argv[1]))
]
pickle.dump(items, open("hardening-notes/embit-hardening/s6/utxo_corpus.pkl", "wb"))
print(len(items), "PSBTs")
