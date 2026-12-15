import sys, random, zlib, pickle
import unittest  # stdlib first: tests/unittest.py would shadow it

sys.path.insert(0, "tests")
from tests import test_fuzz as tf

out = {}
for name in ("psbt", "pset"):
    mutate, parse, check, corpus = tf.TARGETS[name]()
    rng = random.Random(77 * 1000003 + zlib.crc32(name.encode()))
    out[name] = [
        mutate(rng, corpus[i % len(corpus)], corpus) for i in range(int(sys.argv[1]))
    ]
pickle.dump(out, open("hardening-notes/embit-hardening/mutants.pkl", "wb"))
print({k: len(v) for k, v in out.items()})
