"""S5 group B: truncate each value of every PSBT/PSET to 0-3 bytes in the tests
and vector files, one at a time, and record what each tree does with it (S5 group C).
Usage: dup_mutants.py <src> <out>"""

import re, sys, glob
from io import BytesIO
from binascii import a2b_base64

sys.path.insert(0, sys.argv[1])
from embit import compact
from embit.psbt import PSBT
from embit.liquid.pset import PSET

blobs = set()
for f in glob.glob("tests/tests/*.py") + glob.glob(
    "tests/tests/data/**/*", recursive=True
):
    try:
        text = open(f).read()
    except Exception:
        continue
    blobs.update(re.findall(r"cHNi[dl]P8[A-Za-z0-9+/=]+|cHNldP8[A-Za-z0-9+/=]+", text))


def maps(raw):
    """Split the body after the magic into maps of raw key-value pairs."""
    s = BytesIO(raw[5:])
    out, cur = [], []
    while True:
        b = s.read(1)
        if not b:
            break
        s.seek(-1, 1)
        kl = compact.read_from(s)
        if kl == 0:
            out.append(cur)
            cur = []
            continue
        k = s.read(kl)
        vl = compact.read_from(s)
        v = s.read(vl)
        cur.append(compact.to_bytes(kl) + k + compact.to_bytes(vl) + v)
    return out, cur


res = []
for b in sorted(blobs):
    try:
        raw = a2b_base64(b)
        cls = PSET if raw.startswith(b"pset") else PSBT
        cls.parse(raw)  # only PSBTs this tree accepts
        ms, tail = maps(raw)
    except Exception:
        continue
    for mi, m in enumerate(ms):
        for pi, pair in enumerate(m):
            ps = BytesIO(pair)
            k = ps.read(compact.read_from(ps))
            v = ps.read(compact.read_from(ps))
            key = k
            for n in range(min(4, len(v))):
                short = compact.to_bytes(len(k)) + k + compact.to_bytes(n) + v[:n]
                mut = list(ms)
                mut[mi] = m[:pi] + [short] + m[pi + 1 :]
                data = (
                    raw[:5]
                    + b"".join(b"".join(x) + b"\x00" for x in mut)
                    + b"".join(tail)
                )
                try:
                    cls.parse(data)
                    r = "ok"
                except Exception as e:
                    r = "ERR %s %s" % (type(e).__name__, str(e)[:50])
                res.append(
                    "%s map%d key%s len%d %s" % (cls.__name__, mi, key[:1].hex(), n, r)
                )
open(sys.argv[2], "w").write("\n".join(res))
print(len(res), "mutants")
