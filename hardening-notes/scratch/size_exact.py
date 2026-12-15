"""S5 (M5): the running script size must never exceed the compiled size.

For every descriptor that parses, re-parse each miniscript (wsh/sh body, tr
leaves) with an unlimited _ScriptSize and check that the running count equals
the compiled length minus the bytes it leaves out on purpose: OP_VERIFY that
v: appends, the second byte of n in multi() above 16 keys, and the extra 32
bytes of uncompressed keys. Usage: size_exact.py [mutants.pkl]
"""

import sys, json, pickle
import unittest  # stdlib first
from io import BytesIO
from collections import Counter

sys.path.insert(0, "tests")
from tests import test_fuzz as tf
from embit.descriptor import Descriptor
from embit.descriptor import miniscript as M
from embit.descriptor.arguments import Key
from embit.descriptor.taptree import TapLeaf


def walk(node):
    yield node
    for a in getattr(node, "args", ()):
        if isinstance(a, M.Miniscript):
            yield from walk(a)


def left_out(ms):
    n = 0
    for node in walk(ms):
        if isinstance(node, M.V) and node.carg[-1] not in (0xAC, 0xAE, 0x9C, 0x87):
            n += 1
        if isinstance(node, M.Multi) and not isinstance(node, M.MultiA):
            if len(node.args) - 1 > 16:
                n += 1
        for a in node.args:
            if isinstance(a, Key) and not a.taproot:
                n += len(a.compile()) - len(a)
    return n


def leaves(tree):
    t = tree.tree
    if t is None:
        return
    if isinstance(t, TapLeaf):
        yield t
        return
    for sub in t:
        yield from leaves(sub)


descs = list(tf.TARGETS["descriptor"]()[3])
vec = json.load(open("hardening-notes/embit-vectors/desc.json"))
for cases in vec.values():
    descs += [c["desc"] for c in cases if c["mode"] == "valid"]
    descs += [s for c in cases for s in c.get("sub", [])]
if len(sys.argv) > 1:
    descs += pickle.load(open(sys.argv[1], "rb"))
stats = Counter()
for d in descs:
    try:
        desc = Descriptor.from_string(d)
    except Exception:
        stats["no parse"] += 1
        continue
    items = []
    if desc.miniscript is not None:
        items.append((str(desc.miniscript), False))
    if desc.taproot:
        items += [(str(leaf.miniscript), True) for leaf in leaves(desc.taptree)]
    for text, taproot in items:
        size = M._ScriptSize()
        ms = M.Miniscript.read_from(BytesIO(text.encode()), taproot=taproot, size=size)
        compiled = len(ms.compile())
        expected = compiled - left_out(ms)
        if size.size != expected:
            stats["MISMATCH"] += 1
            print("MISMATCH", size.size, expected, compiled, text[:120])
        else:
            stats["exact"] += 1
            if compiled != size.size:
                stats["exact, compiled larger"] += 1
print(len(descs), "descriptors:", dict(stats))
