"""Minimize a fuzz failure:
.venv/bin/python hardening-notes/tools/minimize.py TARGET HEX_OR_PYREPR

Greedy delta debugging: removes chunks while the same failure class
(kind, innermost frame) reproduces under every compress mode tried.
"""

import ast
import os
import random
import sys
import unittest  # noqa: F401  stdlib first; tests/unittest.py is the MicroPython shim

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tests"))

from tests import test_fuzz as tf  # noqa: E402

name, raw = sys.argv[1], sys.argv[2]
mutate, parse, check, corpus = tf.TARGETS[name]()
data = bytes.fromhex(raw) if mutate is tf.mutate_bytes else ast.literal_eval(raw)


def failure(d):
    # try the rng choices that the original run could have made
    for seed in range(6):
        f = tf.check_one(parse, check, random.Random(seed), d)
        if f is not None:
            return f[:2]
    return None


target = failure(data)
print("failure:", target)
if target is None:
    sys.exit("this input does not break the %s contract; nothing to minimize" % name)
n = len(data) // 2
while n >= 1:
    i = 0
    changed = False
    while i < len(data):
        cand = data[:i] + data[i + n :]
        if failure(cand) == target:
            data = cand
            changed = True
        else:
            i += n
    if not changed:
        n //= 2
print(
    "minimized (%d):" % len(data), data.hex() if isinstance(data, bytes) else repr(data)
)
