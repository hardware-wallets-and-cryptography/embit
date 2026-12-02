"""S6: the HDKey paths that need no HMAC (parsing, to_public(), secret, get_public_key(),
taproot_tweak(), the HDError paths). Run on the MicroPython v1.29.0 unix port from outside the repository root (its secp256k1/ C directory
shadows the shim): MICROPYPATH=<repo>/src:<repo>/hardening-notes/scratch/s5-probes/mpshim micropython <this file>.
Compare with the output of CPython (.venv/bin/python <this file>)."""

from binascii import hexlify
from embit.bip32 import HDKey, HDError

# BIP32 test vector 1, chain m
XPRV = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
XPUB = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
prv = HDKey.from_string(XPRV)
pub = prv.to_public()
print(pub.to_string() == XPUB, HDKey.from_string(XPUB).to_string() == XPUB)
print(
    hexlify(prv.secret)[:16],
    hexlify(prv.get_public_key().sec())[:16],
    hexlify(pub.get_public_key().sec())[:16],
)
print(
    hexlify(prv.taproot_tweak().xonly())[:16], hexlify(pub.taproot_tweak().xonly())[:16]
)
for name, fn in (
    ("secret", lambda: pub.secret),
    ("sign", lambda: pub.sign(bytes(32))),
    ("schnorr_sign", lambda: pub.schnorr_sign(bytes(32))),
    ("to_public", lambda: pub.to_public()),
    ("hardened", lambda: pub.child(0, hardened=True)),
):
    try:
        fn()
        print(name, "no error")
    except HDError as e:
        print(name, "HDError", e)
