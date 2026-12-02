"""S6: descriptors through multi(), thresh(), sha256(), ripemd160(), hash160(), andor()
and the literals 0 and 1 (the Miniscript typing commit). Run on the MicroPython v1.29.0 unix port from outside the repository root (its secp256k1/ C directory
shadows the shim): MICROPYPATH=<repo>/src:<repo>/hardening-notes/scratch/s5-probes/mpshim micropython <this file>.
Compare with the output of CPython (.venv/bin/python <this file>)."""

from embit.descriptor import Descriptor

K = "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
K2 = "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556"
for d in (
    "wsh(multi(1,%s,%s))" % (K, K2),
    "wsh(thresh(1,pk(%s),s:pk(%s)))" % (K, K2),
    "wsh(and_v(v:sha256(%s),pk(%s)))" % ("ab" * 32, K),
    "wsh(and_v(v:ripemd160(%s),pk(%s)))" % ("cd" * 20, K),
    "wsh(and_v(v:hash160(%s),pk(%s)))" % ("cd" * 20, K),
    "wsh(or_i(pk(%s),0))" % K,
    "wsh(andor(pk(%s),1,pk(%s)))" % (K, K2),
):
    desc = Descriptor.from_string(d)
    print(str(desc) == d, desc.script_pubkey().serialize()[:6])
