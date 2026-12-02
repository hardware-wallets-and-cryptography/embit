"""S6: HDKey derivation, signing and tweaking (the bip32 typing commit). Needs HMAC-SHA512,
which the stock unix port lacks: run it on CPython in both trees (PYTHONPATH=<tree>/src).
"""

from binascii import hexlify
from embit.bip32 import HDKey, HDError

root = HDKey.from_seed(bytes(range(64)))
xpub = root.to_public()
child = root.derive("m/84h/0h/0h/0/7")
pchild = root.derive("m/84h/0h/0h").to_public().derive([0, 7])
print(child.to_public().to_base58() == pchild.to_base58(), pchild.to_base58()[:16])
print(
    hexlify(child.secret)[:16],
    hexlify(child.get_public_key().sec())[:16],
    hexlify(pchild.get_public_key().sec())[:16],
)
msg = bytes(32)
sig = child.sign(msg)
print(pchild.verify(sig, msg), child.verify(sig, msg))
ssig = child.schnorr_sign(msg)
print(pchild.schnorr_verify(ssig, msg), child.schnorr_verify(ssig, msg))
print(
    hexlify(child.taproot_tweak().xonly())[:16],
    hexlify(pchild.taproot_tweak().xonly())[:16],
)
for name, fn in (
    ("secret", lambda: pchild.secret),
    ("sign", lambda: pchild.sign(msg)),
    ("schnorr_sign", lambda: pchild.schnorr_sign(msg)),
    ("to_public", lambda: xpub.to_public()),
    ("hardened", lambda: xpub.child(0, hardened=True)),
):
    try:
        fn()
        print(name, "no error")
    except HDError as e:
        print(name, "HDError", e)
