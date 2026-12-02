"""S7: rebuild the MicroPython shim's secp256k1.py and _shimkey.py from the
pure-Python backend in a source tree, so MicroPython runs use the code under
test. The stock unix port has no step slices on bytes, so _reverse64 uses
reversed(); everything else is copied. hmac.py, the probe stub, stays as it is.

.venv/bin/python hardening-notes/scratch/s7/make_mpshim.py [SRC_TREE]
(SRC_TREE defaults to src; the shim is hardening-notes/scratch/s5-probes/mpshim)
"""

import os
import sys

src = sys.argv[1] if len(sys.argv) > 1 else "src"
shim = os.path.join(os.path.dirname(__file__), "..", "s5-probes", "mpshim")
util = os.path.join(src, "embit", "util")

backend = open(os.path.join(util, "py_secp256k1.py")).read()
for old, new in (
    ("from . import key as _key\n", "import _shimkey as _key\n"),
    (
        "    return x[::-1] + y[::-1]\n",
        "    return bytes(reversed(x)) + bytes(reversed(y))\n",
    ),
):
    if backend.count(old) != 1:
        sys.exit("expected one %r in py_secp256k1.py" % old)
    backend = backend.replace(old, new)
with open(os.path.join(shim, "secp256k1.py"), "w") as f:
    f.write(backend)
with open(os.path.join(shim, "_shimkey.py"), "w") as f:
    f.write(open(os.path.join(util, "key.py")).read())
print("shim rebuilt from", src)
