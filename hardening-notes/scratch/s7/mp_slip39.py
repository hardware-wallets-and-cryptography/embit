"""S7: the annotated `groups` local of ShareSet.recover() (the slip39.py typing
commit). The stock unix port has no hashlib.pbkdf2_hmac and the shim's hmac is a
stub, so decrypt() returns its input on both interpreters, and only shares that
recover without HMAC are used: the SLIP-0039 vectors with a single share.
Run on the MicroPython v1.29.0 unix port from outside the repository root (its
secp256k1/ C directory shadows the shim):
MICROPYPATH=<repo>/src:<repo>/hardening-notes/scratch/s5-probes/mpshim micropython <this file>.
Compare with the output of CPython (.venv/bin/python <this file>)."""

import json
from binascii import hexlify

from embit.slip39 import Share, ShareSet

ROOT = __file__.rsplit("/", 4)[0]
PATH = ROOT + "/tests/tests/data/vectors/python-shamir-mnemonic/vectors.json"

ShareSet.decrypt = lambda self, secret, passphrase=b"": secret
with open(PATH) as f:
    vectors = json.loads(f.read())
for description, mnemonics, secret, xprv in vectors:
    if secret and len(mnemonics) == 1:
        try:
            shares = ShareSet([Share.parse(m) for m in mnemonics])
            print(description[:40], hexlify(shares.recover()))
        except ValueError as e:
            # extendable backups (vectors 42-45) aren't supported
            print(description[:40], "ValueError:", e)
