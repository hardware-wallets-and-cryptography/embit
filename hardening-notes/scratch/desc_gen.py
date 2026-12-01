import sys, random, pickle
import unittest  # stdlib first

sys.path.insert(0, "tests")
from tests import test_fuzz as tf
from embit.descriptor.checksum import add_checksum

mutate, parse, check, corpus = tf.TARGETS["descriptor"]()
corpus = list(corpus)
corpus += [
    add_checksum(c) for c in corpus if "#" not in c
]  # seeds with correct checksums too
rng = random.Random(9090)
muts = list(corpus) + [
    mutate(rng, corpus[i % len(corpus)], corpus) for i in range(int(sys.argv[1]))
]
pickle.dump(muts, open("hardening-notes/embit-hardening/s4/desc_mutants.pkl", "wb"))
print(len(muts), "with '#':", sum("#" in m for m in muts))
