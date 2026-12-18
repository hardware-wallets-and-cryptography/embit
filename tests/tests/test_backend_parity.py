"""The libsecp256k1 (ctypes) and pure-Python backends agree.

embit runs on libsecp256k1 through ctypes when the library loads and on its own
pure-Python implementation otherwise, so both must give the same keys,
signatures and shared secrets, and refuse the same input. Each test compares
them on seeded cases: random valid ones, boundary values, and serialized keys
and signatures with a bit flipped. Functions only the ctypes backend has (ECDH,
multiplying and combining keys) are compared with values computed on the
pure-Python backend.

The internal 64-byte structures passed in are ones the backends made:
libsecp256k1 doesn't check structures it didn't make (an all-zero public key
aborts the process). CPython only; skipped without the library, unless
EMBIT_REQUIRE_BACKEND is set.
"""

import hashlib
import random
from unittest import TestCase

from embit.util import py_secp256k1 as P
from embit.util.key import SECP256K1_FIELD_SIZE, SECP256K1_ORDER

from .backend import skip_unless_backend

try:
    from embit.util import ctypes_secp256k1 as C
except Exception:
    C = None

N = SECP256K1_ORDER
CASES = 100
# secrets, tweaks and signature numbers at the edges of their ranges
EDGES = [0, 1, 2, (N - 1) // 2, (N + 1) // 2, N - 1, N, N + 1, 2**256 - 1]
DER = "ecdsa_signature_parse_der"
COMPACT = "ecdsa_signature_parse_compact"


def b32(x):
    return x.to_bytes(32, "big")


def flip(data, rng):
    """data with one random bit flipped"""
    i = rng.randrange(len(data))
    return data[:i] + bytes([data[i] ^ 1 << rng.randrange(8)]) + data[i + 1 :]


def outcome(f, *args):
    """f(*args), or the type of the exception it raised"""
    try:
        return f(*args)
    except Exception as e:
        return type(e)


def ecdsa_accepts(backend, serialized, msg, pub, parse):
    """Whether a backend takes a serialized ECDSA signature as valid. A high S,
    and DER numbers out of range, are refused when parsing on pure Python and
    when verifying on libsecp256k1, which parses such numbers as 0."""
    try:
        sig = getattr(backend, parse)(serialized)
    except ValueError:
        return False
    return backend.ecdsa_verify(sig, msg, pub)


@skip_unless_backend(
    C is not None,
    "libsecp256k1 ctypes backend unavailable; pure-Python fallback in use",
)
class BackendParityTest(TestCase):
    def same(self, name, *args):
        """name(*args) on both backends: the same value or exception type"""
        c = outcome(getattr(C, name), *args)
        p = outcome(getattr(P, name), *args)
        shown = [a.hex()[:16] if isinstance(a, bytes) else a for a in args]
        self.assertEqual(c, p, "%s%r" % (name, shown))
        return c

    def accepted(self, serialized, msg, pub, parse):
        """ecdsa_accepts() on both backends, checked to agree"""
        c = ecdsa_accepts(C, serialized, msg, pub, parse)
        self.assertEqual(c, ecdsa_accepts(P, serialized, msg, pub, parse), parse)
        return c

    def test_keys(self):
        rng = random.Random(1)
        for k in [rng.randrange(1, N) for _ in range(CASES)] + EDGES:
            secret = b32(k)
            self.same("ec_seckey_verify", secret)
            self.same("ec_privkey_negate", secret)
            self.same("keypair_create", secret)
            pub = self.same("ec_pubkey_create", secret)
            if not isinstance(pub, bytes):
                continue
            self.same("ec_pubkey_negate", pub)
            self.same("xonly_pubkey_from_pubkey", pub)
            for flag in (C.EC_COMPRESSED, C.EC_UNCOMPRESSED):
                sec = self.same("ec_pubkey_serialize", pub, flag)
                self.assertEqual(self.same("ec_pubkey_parse", sec), pub)
                self.same("ec_pubkey_parse", flip(sec, rng))
        # coordinates of p or more, and every prefix of an uncompressed key
        p = SECP256K1_FIELD_SIZE
        for x in (0, 1, p - 1, p, p + 1, 2**256 - 1):
            for prefix in (b"\x02", b"\x03"):
                self.same("ec_pubkey_parse", prefix + b32(x))
        sec = C.ec_pubkey_serialize(C.ec_pubkey_create(b32(7)), C.EC_UNCOMPRESSED)
        for prefix in range(8):
            self.same("ec_pubkey_parse", bytes([prefix]) + sec[1:])

    def test_ecdsa(self):
        rng = random.Random(2)
        for i in range(CASES):
            secret, msg = b32(rng.randrange(1, N)), rng.randbytes(32)
            pub = C.ec_pubkey_create(secret)
            # RFC6979 nonces, with and without extra entropy
            self.same("ecdsa_sign", msg, secret, None, rng.randbytes(32))
            sig = self.same("ecdsa_sign", msg, secret)
            self.assertTrue(self.same("ecdsa_verify", sig, msg, pub))
            self.assertEqual(self.same("ecdsa_signature_normalize", sig), sig)
            der = self.same("ecdsa_signature_serialize_der", sig)
            compact = self.same("ecdsa_signature_serialize_compact", sig)
            self.assertEqual(self.same(DER, der), sig)
            self.assertEqual(self.same(COMPACT, compact), sig)
            # the same signature with a high S
            s = int.from_bytes(compact[32:], "big")
            high = self.same(COMPACT, compact[:32] + b32(N - s))
            self.assertFalse(self.same("ecdsa_verify", high, msg, pub))
            self.assertEqual(self.same("ecdsa_signature_normalize", high), sig)
            self.assertTrue(self.accepted(der, msg, pub, DER))
            for j in range(4):
                self.accepted(flip(der, rng), msg, pub, DER)
                self.accepted(flip(compact, rng), msg, pub, COMPACT)
                self.assertFalse(self.accepted(der, flip(msg, rng), pub, DER))
        for x in EDGES:
            self.same(COMPACT, b32(x) + b32(5))
            self.same(COMPACT, b32(5) + b32(x))
        for der in (b"", b"\x30", b"\x30\x00", b"\x30\x06\x02\x01\x01\x02\x01\x01"):
            self.same(DER, der)

    def test_largest_low_s(self):
        # a key that signs msg with nonce 3 into S = (n - 1) / 2, and n - S
        msg = bytes(range(32))
        z = int.from_bytes(msg, "big")
        r = int.from_bytes(C.ec_pubkey_serialize(C.ec_pubkey_create(b32(3)))[1:], "big")
        for s, low in (((N - 1) // 2, True), ((N + 1) // 2, False)):
            pub = C.ec_pubkey_create(b32((s * 3 - z) * pow(r, -1, N) % N))
            compact = b32(r) + b32(s)
            der = C.ecdsa_signature_serialize_der(
                C.ecdsa_signature_parse_compact(compact)
            )
            self.assertEqual(self.accepted(compact, msg, pub, COMPACT), low)
            self.assertEqual(self.accepted(der, msg, pub, DER), low)
            sig = self.same(COMPACT, compact)
            self.assertEqual(self.same("ecdsa_signature_normalize", sig) == sig, low)

    def test_schnorr(self):
        rng = random.Random(3)
        for i in range(CASES):
            secret, msg = b32(rng.randrange(1, N)), rng.randbytes(32)
            xonly = self.same("xonly_pubkey_from_pubkey", C.ec_pubkey_create(secret))[0]
            # without aux both skip BIP340's masking; with it they follow BIP340
            self.same("schnorrsig_sign", msg, secret)
            sig = self.same("schnorrsig_sign", msg, secret, None, rng.randbytes(32))
            self.assertTrue(self.same("schnorrsig_verify", sig, msg, xonly))
            for j in range(4):
                self.same("schnorrsig_verify", flip(sig, rng), msg, xonly)
                self.assertFalse(
                    self.same("schnorrsig_verify", sig, flip(msg, rng), xonly)
                )

    def test_tweaks(self):
        rng = random.Random(4)
        for i in range(CASES):
            a, t = rng.randrange(1, N), rng.randrange(1, N)
            secret, tweak = b32(a), b32(t)
            pub = C.ec_pubkey_create(secret)
            self.same("ec_privkey_add", secret, tweak)
            self.same("ec_pubkey_add", pub, tweak)
            # in place: the ctypes backend writes into bytes, the pure-Python
            # one into a bytearray
            for name, value in (
                ("ec_privkey_tweak_add", secret),
                ("ec_pubkey_tweak_add", pub),
            ):
                c, p = bytes(bytearray(value)), bytearray(value)
                getattr(C, name)(c, tweak)
                getattr(P, name)(p, tweak)
                self.assertEqual(c, bytes(p), name)
            # only the ctypes backend multiplies and combines keys
            m = bytes(bytearray(pub))
            C.ec_pubkey_tweak_mul(m, tweak)
            self.assertEqual(m, P.ec_pubkey_create(b32(a * t % N)))
            m = bytes(bytearray(secret))
            C.ec_privkey_tweak_mul(m, tweak)
            self.assertEqual(m, b32(a * t % N))
            combined = C.ec_pubkey_combine(pub, C.ec_pubkey_create(tweak))
            self.assertEqual(combined, P.ec_pubkey_create(b32((a + t) % N)))
        five = C.ec_pubkey_create(b32(5))
        for x in EDGES + [N - 5]:
            self.same("ec_privkey_add", b32(5), b32(x))
            self.same("ec_privkey_add", b32(x), b32(5))
            self.same("ec_pubkey_add", five, b32(x))

    def test_ecdh(self):
        rng = random.Random(5)

        def hashfn(x, y, data):
            return hashlib.sha256(x + y + data).digest()

        for i in range(CASES):
            a, b = rng.randrange(1, N), rng.randrange(1, N)
            pub = C.ec_pubkey_create(b32(a))
            shared = P.ec_pubkey_create(b32(a * b % N))
            sec = P.ec_pubkey_serialize(shared, P.EC_COMPRESSED)
            self.assertEqual(C.ecdh(pub, b32(b)), hashlib.sha256(sec).digest())
            xy = P.ec_pubkey_serialize(shared, P.EC_UNCOMPRESSED)[1:]
            expected = hashlib.sha256(xy + b"embit").digest()
            self.assertEqual(C.ecdh(pub, b32(b), hashfn, b"embit"), expected)

    def test_recovery(self):
        rng = random.Random(6)
        # the pure-Python backend recovers up to four keys to sign
        for i in range(CASES // 4):
            secret, msg = b32(rng.randrange(1, N)), rng.randbytes(32)
            sig = self.same("ecdsa_sign_recoverable", msg, secret)
            compact, recid = self.same(
                "ecdsa_recoverable_signature_serialize_compact", sig
            )
            self.same("ecdsa_recoverable_signature_convert", sig)
            for r in (-1, 0, 1, 2, 3, 4):
                other = self.same(
                    "ecdsa_recoverable_signature_parse_compact", compact, r
                )
                if isinstance(other, bytes):
                    recovered = self.same("ecdsa_recover", other, msg)
                    if r == recid:
                        self.assertEqual(recovered, C.ec_pubkey_create(secret))

    def test_argument_lengths(self):
        # every bytes argument one byte short, one byte long and empty: both
        # backends raise ValueError before calling into libsecp256k1, which
        # would read the length it expects from any buffer
        secret, msg, tweak = b32(7), b32(11), b32(13)
        pub = C.ec_pubkey_create(secret)
        sig = C.ecdsa_sign(msg, secret)
        rsig = C.ecdsa_sign_recoverable(msg, secret)
        compact = C.ecdsa_signature_serialize_compact(sig)
        xonly = C.xonly_pubkey_from_pubkey(pub)[0]
        keypair = C.keypair_create(secret)
        calls = [
            ("ec_pubkey_create", secret),
            ("ec_pubkey_serialize", pub),
            ("ec_seckey_verify", secret),
            ("ec_privkey_negate", secret),
            ("ec_pubkey_negate", pub),
            ("ec_privkey_tweak_add", secret, tweak),
            ("ec_pubkey_tweak_add", pub, tweak),
            ("ec_privkey_add", secret, tweak),
            ("ec_pubkey_add", pub, tweak),
            ("ecdsa_sign", msg, secret, None, tweak),
            ("ecdsa_verify", sig, msg, pub),
            (COMPACT, compact),
            ("ecdsa_signature_serialize_der", sig),
            ("ecdsa_signature_serialize_compact", sig),
            ("ecdsa_signature_normalize", sig),
            ("xonly_pubkey_from_pubkey", pub),
            ("keypair_create", secret),
            ("schnorrsig_sign", msg, keypair, None, tweak),
            ("schnorrsig_verify", C.schnorrsig_sign(msg, keypair), msg, xonly),
            ("ecdsa_sign_recoverable", msg, secret),
            ("ecdsa_recoverable_signature_serialize_compact", rsig),
            ("ecdsa_recoverable_signature_parse_compact", compact, 0),
            ("ecdsa_recoverable_signature_convert", rsig),
            ("ecdsa_recover", rsig, msg),
        ]
        for name, *args in calls:
            for i, arg in enumerate(args):
                if not isinstance(arg, bytes):
                    continue
                for bad in (arg[:-1], arg + b"\x00", b""):
                    if name == "schnorrsig_sign" and len(bad) == 32:
                        continue  # a 32-byte keypair is a secret
                    wrong = args[:i] + [bad] + args[i + 1 :]
                    self.assertIs(self.same(name, *wrong), ValueError, (name, i))
        # only the ctypes backend computes ECDH and multiplies keys
        for name, *args in (
            ("ecdh", pub, secret),
            ("ec_privkey_tweak_mul", secret, tweak),
            ("ec_pubkey_tweak_mul", pub, tweak),
        ):
            for i in range(2):
                for bad in (args[i][:-1], args[i] + b"\x00", b""):
                    wrong = args[:i] + [bad] + args[i + 1 :]
                    self.assertIs(outcome(getattr(C, name), *wrong), ValueError)

    def test_refused_values(self):
        # values libsecp256k1 refuses: both backends raise ValueError
        msg, a = b32(11), 12345
        secret, pub = b32(a), C.ec_pubkey_create(b32(a))
        for x in (0, N, N + 1, 2**256 - 1):
            for name in ("ecdsa_sign", "ecdsa_sign_recoverable"):
                self.assertIs(self.same(name, msg, b32(x)), ValueError, (name, x))
        self.assertIs(self.same("ec_pubkey_serialize", pub, 0), ValueError)
        # recoverable signatures with R or S of n or more
        for r, s in ((N, 1), (1, N), (2**256 - 1, 1)):
            for recid in range(4):
                parsed = self.same(
                    "ecdsa_recoverable_signature_parse_compact", b32(r) + b32(s), recid
                )
                self.assertIs(parsed, ValueError)
        # tweaks that give 0 or the point at infinity, or are n or more; in
        # place, as in test_tweaks
        for t in (N - a, N, N + 1, 2**256 - 1):
            for name, value in (
                ("ec_privkey_tweak_add", secret),
                ("ec_pubkey_tweak_add", pub),
            ):
                c = outcome(getattr(C, name), bytes(bytearray(value)), b32(t))
                p = outcome(getattr(P, name), bytearray(value), b32(t))
                self.assertIs(c, ValueError, (name, t))
                self.assertIs(p, ValueError, (name, t))
        # multiplying by 0 or by n or more
        for t in (0, N, N + 1):
            for name, value in (
                ("ec_privkey_tweak_mul", secret),
                ("ec_pubkey_tweak_mul", pub),
            ):
                c = outcome(getattr(C, name), bytes(bytearray(value)), b32(t))
                self.assertIs(c, ValueError, (name, t))
        # P + (-P) is the point at infinity
        negated = C.ec_pubkey_create(b32(N - a))
        self.assertIs(outcome(C.ec_pubkey_combine, pub, negated), ValueError)
