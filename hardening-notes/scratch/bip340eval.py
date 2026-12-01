import csv
from binascii import unhexlify
from embit import ec
from embit.util import secp256k1
from embit.util import secp256k1 as backend

print(
    "backend:",
    getattr(backend, "_secp", None) is not None and "ctypes" or "python?",
    backend.__name__ if hasattr(backend, "__name__") else "",
)
rows = list(
    csv.DictReader(
        open("hardening-notes/embit-vectors/dl/bitcoin-bips/bip-0340-test-vectors.csv")
    )
)
print(rows[0].keys())
for r in rows:
    sk, pk, aux, msg, sig = (
        unhexlify(r[k])
        for k in ("secret key", "public key", "aux_rand", "message", "signature")
    )
    expected = r["verification result"] == "TRUE"
    notes = []
    if sk:
        priv = ec.PrivateKey(sk)
        notes.append("pub " + ("ok" if priv.xonly() == pk else "MISMATCH"))
        if len(msg) == 32:
            s = secp256k1.schnorrsig_sign(msg, sk, None, aux)
            notes.append("sign " + ("ok" if s == sig else "MISMATCH"))
            if aux == bytes(32):
                notes.append(
                    "ec.sign "
                    + (
                        "ok"
                        if priv.schnorr_sign(msg).serialize() == sig
                        else "MISMATCH"
                    )
                )
        else:
            notes.append("msg len %d" % len(msg))
    try:
        if len(msg) != 32:
            raise NotImplementedError
        got = ec.PublicKey.from_xonly(pk).schnorr_verify(ec.SchnorrSig(sig), msg)
        v = "ok" if got == expected else "VERIFY-MISMATCH got %s" % got
    except NotImplementedError:
        v = "skip msg len %d" % len(msg)
    except Exception as e:
        v = (
            ("ok(%s)" % type(e).__name__)
            if not expected
            else "VERIFY-RAISED %s: %s" % (type(e).__name__, e)
        )
    print(r["index"], expected, v, notes, r["comment"][:50])
