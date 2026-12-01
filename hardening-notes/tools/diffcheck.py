import re, sys, glob, hashlib
from binascii import a2b_base64

src = sys.argv[1]
sys.path.insert(0, src)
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
    for m in re.findall(r"cHNi[dl]P8[A-Za-z0-9+/=]+|cHNldP8[A-Za-z0-9+/=]+", text):
        blobs.add(m)
out = []
for b in sorted(blobs):
    try:
        raw = a2b_base64(b)
    except Exception:
        continue
    cls = PSET if raw.startswith(b"pset") else PSBT
    try:
        p = cls.parse(raw)
        r = "v%s %s" % (p.version, hashlib.sha256(p.serialize()).hexdigest()[:16])
    except Exception as e:
        r = "ERR %s" % type(e).__name__
    out.append(r)
print(len(out), sum(1 for r in out if r.startswith("v2")), "v2")
print(hashlib.sha256("\n".join(out).encode()).hexdigest())
open(sys.argv[2], "w").write("\n".join(out))
