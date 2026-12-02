"""S7: compare the ctypes (libsecp256k1) and pure-Python backends function by
function on seeded valid inputs, boundary values and invalid inputs, and list
every difference (value, or exception type). Calls that can reach a libsecp256k1
ARG_CHECK (which aborts the process) run in a subprocess.

DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib \
    .venv/bin/python hardening-notes/scratch/s7/parity_probe.py [N]
"""

import hashlib
import random
import subprocess
import sys

from embit.util import ctypes_secp256k1 as C
from embit.util import py_secp256k1 as P
from embit.util import key as K

N = K.SECP256K1_ORDER
NH = K.SECP256K1_ORDER_HALF  # (n - 1) / 2, libsecp256k1's SECP256K1_N_H
FP = K.SECP256K1_FIELD_SIZE
G = K.SECP256K1_G
rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
CASES = int(sys.argv[1]) if len(sys.argv) > 1 else 100
diffs = {}


def run(f, *args):
    try:
        return ("ok", f(*args))
    except Exception as e:
        return ("err", type(e).__name__)


def cmp(name, args, c=None, p=None):
    rc = run(getattr(C, name), *args) if c is None else c
    rp = run(getattr(P, name), *args) if p is None else p
    if rc != rp:
        key = (name, rc[0], rp[0])
        diffs.setdefault(key, []).append((args, rc, rp))
    return rc, rp


def b32(x):
    return (x % 2**256).to_bytes(32, "big")


def point(k):
    return K.SECP256K1.affine(K.SECP256K1.mul([(G, k)]))


def internal(pt):
    return pt[0].to_bytes(32, "little") + pt[1].to_bytes(32, "little")


def sig_internal(r, s):
    return r.to_bytes(32, "little") + s.to_bytes(32, "little")


def der(r, s):
    def enc(x):
        b = x.to_bytes((x.bit_length() + 8) // 8, "big")
        return bytes([2, len(b)]) + b

    body = enc(r) + enc(s)
    return bytes([0x30, len(body)]) + body


EDGE = [0, 1, 2, NH, NH + 1, N - 1, N, N + 1, 2**256 - 1]

for i in range(CASES):
    k = rng.randrange(1, N)
    t = rng.randrange(1, N)
    msg = rng.randbytes(32)
    aux = rng.randbytes(32)
    sec = b32(k)
    pub = C.ec_pubkey_create(sec)
    cmp("ec_pubkey_create", [sec])
    for flag in (C.EC_COMPRESSED, C.EC_UNCOMPRESSED):
        cmp("ec_pubkey_serialize", [pub, flag])
        ser = C.ec_pubkey_serialize(pub, flag)
        cmp("ec_pubkey_parse", [ser])
        for j in range(3):
            m = bytearray(ser)
            m[rng.randrange(len(m))] ^= 1 << rng.randrange(8)
            cmp("ec_pubkey_parse", [bytes(m)])
    cmp("ec_seckey_verify", [sec])
    cmp("ec_privkey_negate", [sec])
    cmp("ec_pubkey_negate", [pub])
    cmp("ec_privkey_add", [sec, b32(t)])
    cmp("ec_pubkey_add", [pub, b32(t)])
    # in place: ctypes writes into bytes, pure Python into a bytearray
    for name, first in (("ec_privkey_tweak_add", sec), ("ec_pubkey_tweak_add", pub)):
        bc, bp = bytes(bytearray(first)), bytearray(first)
        rc, rp = run(getattr(C, name), bc, b32(t)), run(getattr(P, name), bp, b32(t))
        cmp(name, [first, b32(t)], (rc[0], bc), (rp[0], bytes(bp)))
    cmp("xonly_pubkey_from_pubkey", [pub])
    cmp("keypair_create", [sec])
    for extra in (None, aux):
        cmp("ecdsa_sign", [msg, sec, None, extra])
        cmp("schnorrsig_sign", [msg, sec, None, extra])
    sig = C.ecdsa_sign(msg, sec)
    cmp("ecdsa_verify", [sig, msg, pub])
    cmp("ecdsa_signature_serialize_der", [sig])
    cmp("ecdsa_signature_serialize_compact", [sig])
    cmp("ecdsa_signature_normalize", [sig])
    d = C.ecdsa_signature_serialize_der(sig)
    compact = C.ecdsa_signature_serialize_compact(sig)
    cmp("ecdsa_signature_parse_der", [d])
    cmp("ecdsa_signature_parse_compact", [compact])
    for j in range(4):
        m = bytearray(d)
        m[rng.randrange(len(m))] ^= 1 << rng.randrange(8)
        cmp("ecdsa_signature_parse_der", [bytes(m)])
        m = bytearray(compact)
        m[rng.randrange(64)] ^= 1 << rng.randrange(8)
        cmp("ecdsa_signature_parse_compact", [bytes(m)])
        m = bytearray(sig)
        m[rng.randrange(64)] ^= 1 << rng.randrange(8)
        cmp("ecdsa_verify", [bytes(m), msg, pub])
        cmp("ecdsa_signature_normalize", [bytes(m)])
    ssig = C.schnorrsig_sign(msg, sec, None, aux)
    xonly = C.xonly_pubkey_from_pubkey(pub)[0]
    cmp("schnorrsig_verify", [ssig, msg, xonly])
    for j in range(4):
        m = bytearray(ssig)
        m[rng.randrange(64)] ^= 1 << rng.randrange(8)
        cmp("schnorrsig_verify", [bytes(m), msg, xonly])
    rsig = C.ecdsa_sign_recoverable(msg, sec)
    cmp("ecdsa_sign_recoverable", [msg, sec])
    cmp("ecdsa_recoverable_signature_serialize_compact", [rsig])
    cmp("ecdsa_recoverable_signature_convert", [rsig])
    for recid in range(4):
        cmp("ecdsa_recoverable_signature_parse_compact", [compact, recid])
        cmp("ecdsa_recover", [rsig[:64] + bytes([recid]), msg])
    # a valid signature with s = (n - 1) / 2: the largest low S
    R = point(rng.randrange(1, N))
    r = R[0] % N
    z = int.from_bytes(msg, "big")
    rinv = K.modinv(r, N)
    Q = K.SECP256K1.affine(
        K.SECP256K1.mul([(R, NH * rinv % N), (G, (N - z) * rinv % N)])
    )
    cmp("ecdsa_verify", [sig_internal(r, NH), msg, internal(Q)])
    cmp("ecdsa_signature_parse_der", [der(r, NH)])
    cmp("ecdsa_signature_normalize", [sig_internal(r, NH)])
    cmp("ecdsa_signature_normalize", [sig_internal(r, NH + 1)])
    cmp("ecdsa_signature_parse_der", [der(r, NH + 1)])

for x in EDGE:
    cmp("ec_seckey_verify", [b32(x)])
    cmp("ec_pubkey_create", [b32(x)])
    cmp("ec_privkey_add", [b32(5), b32(x)])
    cmp("ec_privkey_add", [b32(x), b32(5)])
    cmp("ec_pubkey_add", [C.ec_pubkey_create(b32(5)), b32(x)])
    cmp("ecdsa_signature_parse_compact", [b32(x) + b32(5)])
    cmp("ecdsa_signature_parse_compact", [b32(5) + b32(x)])
    cmp("ecdsa_sign", [bytes(32), b32(x)])
    cmp("keypair_create", [b32(x)])
cmp("ec_privkey_add", [b32(5), b32(N - 5)])
cmp("ec_pubkey_add", [C.ec_pubkey_create(b32(5)), b32(N - 5)])
for x in (0, 1, 2, FP - 1, FP, FP + 1, 2**256 - 1):
    for prefix in (2, 3):
        cmp("ec_pubkey_parse", [bytes([prefix]) + b32(x)])
for prefix in range(8):
    cmp(
        "ec_pubkey_parse",
        [bytes([prefix]) + C.ec_pubkey_serialize(pub, C.EC_UNCOMPRESSED)[1:]],
    )
for size in (0, 31, 33, 63, 65):
    for name, args in (
        ("ec_pubkey_create", [bytes(size)]),
        ("ec_pubkey_serialize", [bytes(size)]),
        ("ecdsa_signature_parse_compact", [bytes(size)]),
        ("ecdsa_verify", [bytes(size), bytes(32), pub]),
        (
            "schnorrsig_verify",
            [bytes(size), bytes(32), C.xonly_pubkey_from_pubkey(pub)[0]],
        ),
        ("ec_privkey_negate", [bytes(size)]),
        ("ec_pubkey_negate", [bytes(size)]),
    ):
        cmp(name, args)
for d in (
    b"",
    b"\x30",
    b"\x30\x00",
    b"\x30\x06\x02\x01\x01\x02\x01\x01",
    der(N, 1),
    der(1, N),
):
    cmp("ecdsa_signature_parse_der", [d])

# recids outside 0-3 can reach ARG_CHECK(recid >= 0 && recid <= 3): subprocess
for recid in (-1, 4, 5):
    code = (
        "from embit.util import ctypes_secp256k1 as C\n"
        "try:\n"
        "    C.ecdsa_recoverable_signature_parse_compact(bytes([1]) * 64, %d)\n"
        "    print('ok')\n"
        "except Exception as e:\n"
        "    print('err', type(e).__name__)\n" % recid
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    rc = (
        ("exit %d" % out.returncode, out.stderr.strip()[:50])
        if out.returncode
        else tuple(out.stdout.split())
    )
    rp = run(P.ecdsa_recoverable_signature_parse_compact, bytes([1]) * 64, recid)
    rp = (rp[0],) if rp[0] == "ok" else rp
    if rc != rp:
        diffs.setdefault(
            ("ecdsa_recoverable_signature_parse_compact recid", str(rc), str(rp)), []
        ).append(recid)

# ctypes-only functions against values computed with the pure-Python curve
for i in range(CASES // 4):
    a, b = rng.randrange(1, N), rng.randrange(1, N)
    pa = C.ec_pubkey_create(b32(a))
    exp = hashlib.sha256(
        P.ec_pubkey_serialize(P.ec_pubkey_create(b32(a * b % N)))
    ).digest()
    if C.ecdh(pa, b32(b)) != exp:
        diffs.setdefault(("ecdh", "value", ""), []).append((a, b))
    pm = bytes(bytearray(pa))
    C.ec_pubkey_tweak_mul(pm, b32(b))
    if pm != P.ec_pubkey_create(b32(a * b % N)):
        diffs.setdefault(("ec_pubkey_tweak_mul", "value", ""), []).append((a, b))
    sm = bytes(bytearray(b32(a)))
    C.ec_privkey_tweak_mul(sm, b32(b))
    if sm != b32(a * b % N):
        diffs.setdefault(("ec_privkey_tweak_mul", "value", ""), []).append((a, b))
    if C.ec_pubkey_combine(pa, C.ec_pubkey_create(b32(b))) != P.ec_pubkey_create(
        b32((a + b) % N)
    ):
        diffs.setdefault(("ec_pubkey_combine", "value", ""), []).append((a, b))

for (name, kc, kp), items in sorted(diffs.items(), key=lambda kv: kv[0][0]):
    print(
        "%-48s ctypes %-4s py %-4s %4d  e.g. %s"
        % (name, kc, kp, len(items), repr(items[0])[:150])
    )
print(len(diffs), "kinds of differences")
if len(sys.argv) > 3:
    for (name, kc, kp), items in diffs.items():
        if name == sys.argv[3]:
            for args, rc, rp in items:
                print(
                    [a.hex() if isinstance(a, bytes) else a for a in args],
                    (
                        rc
                        if rc[0] == "err"
                        else ("ok", rc[1].hex() if isinstance(rc[1], bytes) else rc[1])
                    ),
                    (
                        rp
                        if rp[0] == "err"
                        else ("ok", rp[1].hex() if isinstance(rp[1], bytes) else rp[1])
                    ),
                )
