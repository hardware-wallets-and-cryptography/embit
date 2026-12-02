"""S7: run RegressionTest methods on the MicroPython v1.29.0 unix port, with the
shim of hardening-notes/scratch/s5-probes/mpshim as its secp256k1 module (rebuild
it from src first with scratch/s7/make_mpshim.py). Run from outside the
repository root (its secp256k1/ C directory shadows the shim):

R=<repo>; cd /tmp && MICROPYPATH=$R/tests/tests:$R/tests:$R/src:$R/hardening-notes/scratch/s5-probes/mpshim \
    micropython $R/hardening-notes/scratch/s7/mp_regressions.py test_name ...

The shim's ECDSA verification needs int.bit_length(), which MicroPython lacks,
so tests that verify ECDSA signatures can't run this way.
"""

import sys

import test_regressions

t = test_regressions.RegressionTest()
for name in sys.argv[1:]:
    getattr(t, name)()
    print(name, "passed")
