"""Run RegressionTest methods on MicroPython 1.12's stock unix port as the
custom build makes it (hardening-notes/embit-hardening/mp112/bin/micropython-stock,
from scratch/s8/build_mp112.sh; no other MicroPython is allowed: "Interpreters"
in hardening-notes/README.md), with the shim of
hardening-notes/scratch/mpshim as its secp256k1 module (rebuild it from
src first with scratch/make_mpshim.py). Run from outside the repository root
(its secp256k1/ C directory shadows the shim):

R=<repo>; cd /tmp && MICROPYPATH=$R/tests/tests:$R/tests:$R/src:$R/hardening-notes/scratch/mpshim \
    $R/hardening-notes/embit-hardening/mp112/bin/micropython-stock \
    $R/hardening-notes/scratch/mp_regressions.py test_name ...

The shim's ECDSA verification needs int.bit_length(), which MicroPython lacks,
so tests that verify ECDSA signatures can't run this way.

Exits 0 only if every named test ran and passed. It stops at the first
failure, skip or unknown name with a non-zero exit, and exits 2 if no test
is named.
"""

import sys

import test_regressions
from unittest import SkipTest

names = sys.argv[1:]
if not names:
    print("usage: mp_regressions.py test_name ...")
    sys.exit(2)

t = test_regressions.RegressionTest()
for name in names:
    if not name.startswith("test"):
        raise ValueError("not a test method: %s" % name)
    method = getattr(t, name)
    getattr(t, "setUp", lambda: None)()
    try:
        method()
    except SkipTest as e:
        print(name, "skipped:", e.args[0] if e.args else "")
        sys.exit(1)
    finally:
        getattr(t, "tearDown", lambda: None)()
    print(name, "passed")
print("%d passed" % len(names))
