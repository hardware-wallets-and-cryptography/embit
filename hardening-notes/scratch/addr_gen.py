import sys, random, pickle
import unittest  # stdlib first: tests/unittest.py would shadow it

sys.path.insert(0, "tests")
from tests import test_fuzz as tf

mutate, parse, check, corpus = tf.TARGETS["address"]()
rng = random.Random(4242)
muts = list(corpus) + [
    mutate(rng, corpus[i % len(corpus)], corpus) for i in range(int(sys.argv[1]))
]
pickle.dump(muts, open("hardening-notes/embit-hardening/s4/addr_mutants.pkl", "wb"))
print(len(muts))
