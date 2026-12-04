# MicroPython: largest and_v chain each operation survives, with the depth
# limit lifted. Run it on the custom MicroPython 1.12 build only
# (hardening-notes/embit-hardening/mp112/bin/micropython or micropython-32k; README.md,
# "Interpreters"), from outside the repository root, with MICROPYPATH=<tree>/src.
import sys
from io import BytesIO
from embit.descriptor import miniscript
from embit.descriptor.miniscript import Miniscript
from embit.descriptor import Descriptor

miniscript.MAX_MINISCRIPT_DEPTH = 10000
SIZED = hasattr(miniscript, "_ScriptSize")


def chain(n):
    return "and_v(v:older(1)," * n + "older(1)" + ")" * n


def parse(n):
    return Miniscript.read_from(BytesIO(chain(n).encode()))


def parse_sized(n):
    size = miniscript._ScriptSize(3600, "P2WSH")
    return Miniscript.read_from(BytesIO(chain(n).encode()), size=size)


def desc(n):
    return Descriptor.from_string("wsh(%s)" % chain(n))


def largest(op):
    best = 0
    for n in range(1, 120):
        try:
            op(n)
        except RuntimeError:
            break
        best = n
    return best


ops = [("parse", parse), ("descriptor", desc)]
if SIZED:
    ops.insert(1, ("parse size=", parse_sized))
for name, op in ops:
    print(name, largest(op))
