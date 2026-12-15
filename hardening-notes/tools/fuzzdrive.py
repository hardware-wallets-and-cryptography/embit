"""Local fuzz driver: .venv/bin/python hardening-notes/tools/fuzzdrive.py ITERS [SEED] [target ...]"""

import os
import sys
import time
import unittest  # noqa: F401  stdlib first; tests/unittest.py is the MicroPython shim

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tests"))

from tests import test_fuzz as tf  # noqa: E402

iters = int(sys.argv[1])
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 0
names = sys.argv[3:] or list(tf.TARGETS)
total = 0.0
bad = 0
for name in names:
    t = time.perf_counter()
    failures = tf.run_target(name, iterations=iters, seed=seed)
    dt = time.perf_counter() - t
    total += dt
    print("%-20s %7.2fs %s" % (name, dt, "ok" if not failures else "FAIL"), flush=True)
    if failures:
        bad += 1
        print(tf.format_failures(name, failures), flush=True)
print("TOTAL %.1fs, %d failing targets" % (total, bad))
