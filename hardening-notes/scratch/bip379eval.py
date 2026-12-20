"""embit against BIP379's miniscript vectors (bitcoin/bips@9f3d3bc6, bip-0379/).

Usage: PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/bip379eval.py DIR OUT
DIR holds valid_from_alloy.txt, invalid.txt, edge_cases.txt and
scripts_from_rust[_tap].tsv. Writes one line per vector that embit gets wrong
to OUT and prints counts per file and failure kind.
"""

import re
import sys
from binascii import hexlify
from collections import Counter

from embit import ec
from embit.descriptor import Descriptor
from embit.descriptor.miniscript import Miniscript
from io import BytesIO

DIR, OUT = sys.argv[1], sys.argv[2]
SEC = {}
for i in range(26):
    pub = ec.PrivateKey((i + 1).to_bytes(32, "big")).get_public_key()
    SEC[chr(65 + i)] = (hexlify(pub.sec()).decode(), hexlify(pub.xonly()).decode())
LETTER = re.compile(r"(?<=[(,])([A-Z])(?=[,)])")


def subst(expr, tap=False):
    return LETTER.sub(lambda m: SEC[m.group(1)][1 if tap else 0], expr)


def parse(expr, tap=False):
    m = Miniscript.read_from(BytesIO(subst(expr, tap).encode()), taproot=tap)
    m.verify()
    return m


bad, counts = [], Counter()


def record(fname, kind, line, extra=""):
    counts[(fname, kind)] += 1
    bad.append("%s %s %s %s" % (fname, kind, line[:120], extra))


for fname in ("valid_from_alloy.txt",):
    for line in open("%s/%s" % (DIR, fname)):
        expr, typ = line.split()
        counts[(fname, "total")] += 1
        try:
            m = parse(expr)
        except Exception as e:
            record(fname, "rejected", expr, "%s: %s" % (type(e).__name__, str(e)[:60]))
            continue
        want = typ[0] + "".join(sorted(p for p in typ[1:] if p in "zondu"))
        got = m.type + "".join(sorted(m.properties))
        if got != want:
            record(fname, "type", expr, "want %s got %s" % (want, got))
        try:
            Descriptor.from_string("wsh(%s)" % subst(expr))
        except Exception as e:
            record(fname, "wsh", expr, "%s: %s" % (type(e).__name__, str(e)[:60]))

for line in open("%s/invalid.txt" % DIR):
    expr = line.strip()
    counts[("invalid.txt", "total")] += 1
    try:
        Descriptor.from_string("wsh(%s)" % subst(expr))
        record("invalid.txt", "accepted", expr)
    except Exception as e:
        counts[("invalid.txt", "raised " + type(e).__name__)] += 1

for line in open("%s/edge_cases.txt" % DIR):
    expr = line.strip()
    counts[("edge_cases.txt", "total")] += 1
    try:
        parse(expr)
    except Exception as e:
        record(
            "edge_cases.txt",
            "rejected",
            expr,
            "%s: %s" % (type(e).__name__, str(e)[:60]),
        )

for fname, tap in (
    ("scripts_from_rust.tsv", False),
    ("scripts_from_rust_tap.tsv", True),
):
    for line in open("%s/%s" % (DIR, fname)):
        expr, want = line.rstrip("\n").split("\t")
        counts[(fname, "total")] += 1
        try:
            got = hexlify(parse(expr, tap).compile()).decode()
        except Exception as e:
            got = "ERR"
            err = "%s: %s" % (type(e).__name__, str(e)[:60])
        else:
            err = ""
        if got != want:
            kind = (
                "wrongscript"
                if got != "ERR" and want != "ERR"
                else ("rejected" if got == "ERR" else "accepted")
            )
            record(fname, kind, expr, err or ("want %s got %s" % (want[:40], got[:40])))

open(OUT, "w").write("\n".join(bad) + "\n")
for k in sorted(counts):
    print(k, counts[k])
