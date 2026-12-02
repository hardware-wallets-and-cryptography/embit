"""S7: key origins, multipath derivation checks and KeyHash.parse_key() (the
descriptor/arguments.py typing commit). Run on the MicroPython v1.29.0 unix port
from outside the repository root (its secp256k1/ C directory shadows the shim):
MICROPYPATH=<repo>/src:<repo>/hardening-notes/scratch/s5-probes/mpshim micropython <this file>.
Compare with the output of CPython (.venv/bin/python <this file>)."""

from binascii import hexlify

from embit.descriptor import Descriptor
from embit.descriptor.arguments import Key, KeyHash, KeyOrigin
from embit.psbt import DerivationPath

XPUB = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2g"
    "Z29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)
K = "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
H = "1ad3ca2d247b8e8888e41f89ac8bef217d83f33f"

print(str(KeyOrigin.from_string("deadbeef/84h/0h/0h")))
key = Key.from_string("[deadbeef/84h/0h/0h]%s/<0;1>/*" % XPUB)
fp = b"\xde\xad\xbe\xef"
for path in ([0x80000054, 0x80000000, 0x80000000, 1, 5], [0, 5], [2, 5]):
    print(key.check_derivation(DerivationPath(fp, path)))
print(KeyOrigin(fp, [0x80000054, 1, 5]))
print(KeyHash.parse_key(H.encode()))
print(KeyHash.parse_key(K.encode(), False)[1])
for d in ("wsh(pkh(%s))" % K, "wsh(c:pk_h(%s))" % H):
    desc = Descriptor.from_string(d)
    print(str(desc) == d, hexlify(desc.script_pubkey().serialize()))
