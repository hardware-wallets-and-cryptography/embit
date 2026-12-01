import sys, unittest

sys.path.insert(0, "tests")
from tests import test_fuzz as tf

for name, seed in (("transaction", 1), ("transaction", 2), ("ltransaction", 3)):
    failures = tf.run_target(name, iterations=20000, seed=seed)
    for (kind, where), (count, data, msg) in failures.items():
        print(name, seed, kind, where, count, data.hex())
