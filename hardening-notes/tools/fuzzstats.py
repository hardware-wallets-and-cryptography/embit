"""Acceptance rate per target: .venv/bin/python hardening-notes/tools/fuzzstats.py ITERS [target ...]"""

import os
import random
import sys
import zlib
import unittest  # noqa: F401  stdlib first

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tests"))
from tests import test_fuzz as tf  # noqa: E402

iters = int(sys.argv[1])
for name in sys.argv[2:] or list(tf.TARGETS):
    mutate, parse, check, corpus = tf.TARGETS[name]()
    rng = random.Random(zlib.crc32(name.encode()))

    ok = 0
    for i in range(iters):
        data = mutate(rng, corpus[i % len(corpus)], corpus)
        try:
            parse(rng, data)
            ok += 1
        except Exception:
            pass
    print(
        "%-20s corpus %3d  accepted %5.1f%%" % (name, len(corpus), 100.0 * ok / iters)
    )
