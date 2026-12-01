"""S5 group D: mutate every value in the input maps of every PSBT/PSET in the
tests and vector files (byte flips, truncation, an extra byte, sighash types),
one at a time, and record what each tree does with it.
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
            if mi == 0 or not v:
                continue
            variants = [
                v[:-1],
                v + b"\x01",
                v[:-1] + b"\x00",
                v[:-1] + b"\x04",
                b"\x31" + v[1:],
            ]
            variants += [
                v[:i] + bytes([v[i] ^ 0x80]) + v[i + 1 :] for i in range(min(len(v), 8))
            ]
            for n, nv in enumerate(variants):
                short = compact.to_bytes(len(k)) + k + compact.to_bytes(len(nv)) + nv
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
                    "%s map%d key%s var%d %s" % (cls.__name__, mi, key[:1].hex(), n, r)
                )
open(sys.argv[2], "w").write("\n".join(res))
print(len(res), "mutants")
