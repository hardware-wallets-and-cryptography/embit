"""BIP379 miniscript test vectors, see data/vectors/README.md. CPython only.

BIP379, "Test Vectors", "Conventions": a key argument A..Z stands for the
public key of the secret 1..26, compressed in P2WSH and x-only in Tapscript;
a type string is the basic type and its properties in any order. embit
computes the basic type and the correctness properties z, o, n, d and u, not
the malleability properties m, s, f and e, which are left out of the
comparison (embit has no sanity checks).
"""

import os
import re
from binascii import hexlify
from io import BytesIO
from unittest import TestCase

from embit import ec
from embit.descriptor import Descriptor
from embit.descriptor.errors import MiniscriptError
from embit.descriptor.miniscript import Miniscript

VECTORS = os.path.join(
    os.path.dirname(__file__), "data", "vectors", "bitcoin-bips", "bip-0379"
)

KEYS = {}
for _i in range(26):
    _pub = ec.PrivateKey((_i + 1).to_bytes(32, "big")).get_public_key()
    KEYS[chr(ord("A") + _i)] = (
        hexlify(_pub.sec()).decode(),
        hexlify(_pub.xonly()).decode(),
    )
# a key argument: one capital letter between ( or , and , or )
KEY_ARGUMENT = re.compile(r"(?<=[(,])([A-Z])(?=[,)])")


def with_keys(expr, taproot=False):
    """The expression with each key letter replaced by its public key."""
    return KEY_ARGUMENT.sub(lambda m: KEYS[m.group(1)][1 if taproot else 0], expr)


def lines(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def parse(expr, taproot=False):
    """Parse and type-check a miniscript expression."""
    ms = Miniscript.read_from(BytesIO(with_keys(expr, taproot).encode()), taproot)
    ms.verify()
    return ms


class MiniscriptVectorsTest(TestCase):
    def test_valid(self):
        """valid_from_alloy.txt: each expression is a valid top level (it
        parses in wsh()) and has the type and properties given."""
        vectors = [line.split(" ") for line in lines("valid_from_alloy.txt")]
        for expr, typ in vectors:
            with self.subTest(expr=expr):
                desc = Descriptor.from_string("wsh(%s)" % with_keys(expr))
                ms = desc.miniscript
                want = typ[0] + "".join(sorted(p for p in typ[1:] if p in "zondu"))
                self.assertEqual(ms.type + "".join(sorted(ms.properties)), want)
        self.assertEqual(len(vectors), 5896)

    def test_invalid(self):
        """invalid.txt: each expression is rejected."""
        vectors = lines("invalid.txt")
        for expr in vectors:
            with self.subTest(expr=expr):
                with self.assertRaises(MiniscriptError):
                    Descriptor.from_string("wsh(%s)" % with_keys(expr))
        self.assertEqual(len(vectors), 5574)

    def test_edge_cases(self):
        """edge_cases.txt: thresh at k=1 and k=n, multi with 1 and 20 keys,
        the hash fragments, the timelock boundaries and the sugar forms
        parse and type-check."""
        vectors = lines("edge_cases.txt")
        for expr in vectors:
            with self.subTest(expr=expr):
                parse(expr)
        self.assertEqual(len(vectors), 42)

    def test_scripts(self):
        """scripts_from_rust[_tap].tsv: each expression compiles to the
        script given, in P2WSH and in Tapscript; ERR means it has no
        encoding there, so it is rejected."""
        for name, taproot in (
            ("scripts_from_rust.tsv", False),
            ("scripts_from_rust_tap.tsv", True),
        ):
            vectors = [line.split("\t") for line in lines(name)]
            for expr, script in vectors:
                with self.subTest(file=name, expr=expr):
                    if script == "ERR":
                        with self.assertRaises(MiniscriptError):
                            parse(expr, taproot)
                    else:
                        compiled = parse(expr, taproot).compile()
                        self.assertEqual(hexlify(compiled).decode(), script)
            self.assertEqual(len(vectors), 8198)
