"""S8: the largest depth each recursive operation survives on MicroPython, with
embit's depth limits lifted; one depth per process, so a stack overflow can't
leave the interpreter in a bad state. Driven by mp_depthscan.sh; by hand:

cd /tmp && MICROPYPATH=<tree>/src <micropython> mp_depth_ops.py "<op>" <n>

prints "ok" or "recursion" (RuntimeError: maximum recursion depth exceeded).
Ops: "and_v len()", "and_v str()" (an and_v chain), "v...: compile()" (a chain
of v: wrappers; slow, each level compiles its argument twice), "taptree parse",
"taptree str()" (a tr() tree n levels deep). Run outside the repository root:
its secp256k1/ C directory would shadow MicroPython's secp256k1 module.
"""

import sys
from io import BytesIO

from embit.descriptor import Descriptor, miniscript
from embit.descriptor.miniscript import Miniscript

try:
    from embit.descriptor import taptree

    taptree.MAX_TAPTREE_DEPTH = 100000
except ImportError:
    taptree = None
miniscript.MAX_MINISCRIPT_DEPTH = 100000
X = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def chain(n):
    return "and_v(v:older(1)," * n + "older(1)" + ")" * n


def ms(s):
    return Miniscript.read_from(BytesIO(s.encode()))


def tree(n):
    leaf = "pk(%s)" % X
    return Descriptor.from_string(
        "tr(%s,%s)" % (X, ("{%s," % leaf) * n + leaf + "}" * n)
    )


ops = {
    "and_v len()": lambda n: len(ms(chain(n))),
    "and_v str()": lambda n: str(ms(chain(n))),
    "v...: compile()": lambda n: ms("v" * n + ":older(1)").compile(),
    "taptree parse": tree,
    "taptree str()": lambda n: str(tree(n)),
}
name, n = sys.argv[1], int(sys.argv[2])
try:
    ops[name](n)
    print("ok")
except RuntimeError:
    print("recursion")
