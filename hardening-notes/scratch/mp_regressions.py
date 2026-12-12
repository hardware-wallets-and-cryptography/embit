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
"""

import sys

import test_regressions

t = test_regressions.RegressionTest()
for name in sys.argv[1:]:
    getattr(t, name)()
    print(name, "passed")
