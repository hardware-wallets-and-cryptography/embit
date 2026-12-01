from binascii import hexlify, unhexlify
from embit import ec
from embit.util import secp256k1

P = 2**256 - 2**32 - 977
print("backend:", secp256k1.__name__ if hasattr(secp256k1, "__name__") else secp256k1)
for x in (P + 1, P, P + 2, 2**256 - 1, 1):
    for prefix in (b"\x02", b"\x03"):
        sec = prefix + x.to_bytes(32, "big")
        try:
            k = ec.PublicKey.parse(sec)
            print(
                "ACCEPTED",
                hexlify(sec[:2]).decode(),
                hex(x)[-8:],
                "->",
                hexlify(k.sec()).decode()[-8:],
            )
        except Exception as e:
            print(
                "rejected", hexlify(sec[:2]).decode(), hex(x)[-8:], type(e).__name__, e
            )
    try:
        k = ec.PublicKey.from_xonly(x.to_bytes(32, "big"))
        print("ACCEPTED xonly", hex(x)[-8:], "->", hexlify(k.xonly()).decode()[-8:])
    except Exception as e:
        print("rejected xonly", hex(x)[-8:], type(e).__name__, e)
# uncompressed with x or y >= p
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
for x, y in ((G[0] + P, G[1]), (G[0], G[1] + P)):
    sec = (
        b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        if x < 2**256 and y < 2**256
        else None
    )
    if sec is None:
        print("skip (>= 2^256)")
        continue
    try:
        k = ec.PublicKey.parse(sec)
        print("ACCEPTED 04", hexlify(k.sec(compressed=False)).decode()[:10])
    except Exception as e:
        print("rejected 04", type(e).__name__, e)
