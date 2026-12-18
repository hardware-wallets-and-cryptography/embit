import ctypes
import inspect
import re
from binascii import hexlify
from hashlib import sha256
from unittest import TestCase
from embit.util import py_secp256k1
from embit.util.key import SECP256K1_ORDER
from .backend import skip_unless_backend

try:
    from embit.util import ctypes_secp256k1
except Exception:  # pragma: no cover - environment dependent
    ctypes_secp256k1 = None
    print(
        "[tests] libsecp256k1 ctypes backend unavailable; "
        "skipping ctypes parity tests and using pure-Python fallback."
    )
    _CTYPES_AVAILABLE = False
else:
    _CTYPES_AVAILABLE = True
    _CTYPES_SECP = getattr(ctypes_secp256k1, "_secp", None)


def _ctypes_has_symbol(name):
    if not _CTYPES_AVAILABLE or _CTYPES_SECP is None:
        return False
    try:
        getattr(_CTYPES_SECP, name)
        return True
    except AttributeError:
        return False


_RECOVERY_AVAILABLE = all(
    _ctypes_has_symbol(symbol)
    for symbol in (
        "secp256k1_ecdsa_sign_recoverable",
        "secp256k1_ecdsa_recoverable_signature_parse_compact",
        "secp256k1_ecdsa_recoverable_signature_serialize_compact",
        "secp256k1_ecdsa_recoverable_signature_convert",
        "secp256k1_ecdsa_recover",
    )
)
_SCHNORR_AVAILABLE = all(
    _ctypes_has_symbol(symbol)
    for symbol in (
        "secp256k1_xonly_pubkey_from_pubkey",
        "secp256k1_schnorrsig_verify",
        "secp256k1_schnorrsig_sign",
        "secp256k1_keypair_create",
    )
)


@skip_unless_backend(
    _CTYPES_AVAILABLE,
    "libsecp256k1 ctypes backend unavailable; pure-Python fallback in use",
)
class BindingsTest(TestCase):
    @skip_unless_backend(
        _ctypes_has_symbol("secp256k1_ecdh"),
        "ctypes backend missing secp256k1_ecdh; skipping its binding check",
    )
    def test_ecdh_binding_has_argument_types(self):
        # Without argtypes ctypes passes a Python int as a C int, so the 64-bit
        # context pointer reached secp256k1_ecdh() cut to 32 bits. Its list
        # named CFUNCTYPE, which is no ctypes type: the assignment raised a
        # TypeError that the backend setup ignored.
        self.assertEqual(len(_CTYPES_SECP.secp256k1_ecdh.argtypes or ()), 6)
        # the secret is SHA256 of the compressed point 7 * (11 * G)
        pub = ctypes_secp256k1.ec_pubkey_create((11).to_bytes(32, "big"))
        point = py_secp256k1.ec_pubkey_create((77).to_bytes(32, "big"))
        sec = py_secp256k1.ec_pubkey_serialize(point, py_secp256k1.EC_COMPRESSED)
        secret = ctypes_secp256k1.ecdh(pub, (7).to_bytes(32, "big"))
        self.assertEqual(secret, sha256(sec).digest())

    def test_every_binding_declares_its_arguments(self):
        # Without argtypes ctypes passes a Python int as a C int, so the 64-bit
        # context pointer reaches libsecp256k1 cut to 32 bits. Besides
        # secp256k1_ecdh(), secp256k1_ecdsa_signature_normalize() had none.
        source = inspect.getsource(ctypes_secp256k1)
        names = sorted(set(re.findall(r"_secp\.(secp256k1_\w+)\(", source)))
        self.assertTrue(len(names) > 40)
        for name in names:
            if _ctypes_has_symbol(name):
                self.assertIsNotNone(getattr(_CTYPES_SECP, name).argtypes, name)

    @skip_unless_backend(
        _ctypes_has_symbol("secp256k1_pedersen_blind_generator_blind_sum"),
        "ctypes backend missing the rangeproof module; skipping its binding check",
    )
    def test_blind_sum_does_not_change_its_arguments(self):
        # libsecp256k1 writes the result over the last blinding factor. The
        # binding meant to pass a copy, but bytes() of a bytes object is that
        # object, so the caller's bytes changed in place, constants included.
        values = [7, 3, 4]
        abfs = [bytes([i]) * 32 for i in (1, 2, 3)]
        vbfs = [bytes([i]) * 32 for i in (4, 5, 6)]
        last = ctypes_secp256k1.pedersen_blind_generator_blind_sum(
            values, abfs, vbfs, 1
        )
        self.assertEqual(abfs, [bytes([i]) * 32 for i in (1, 2, 3)])
        self.assertEqual(vbfs, [bytes([i]) * 32 for i in (4, 5, 6)])
        # as the last output's factor, it balances the input against the
        # outputs: the sums of value * abf + vbf are equal mod n
        r = [int.from_bytes(f, "big") for f in abfs]
        s = [int.from_bytes(f, "big") for f in vbfs[:-1] + [last]]
        terms = [v * a + b for v, a, b in zip(values, r, s)]
        self.assertEqual(terms[0] % SECP256K1_ORDER, sum(terms[1:]) % SECP256K1_ORDER)

    @skip_unless_backend(
        _ctypes_has_symbol("secp256k1_pedersen_blind_generator_blind_sum"),
        "ctypes backend missing the rangeproof module; skipping its binding check",
    )
    def test_blind_sum_checks_its_arguments(self):
        # libsecp256k1 reads two 32-byte factors per value, past the end of
        # shorter ones, and aborts the process for too many inputs
        blind_sum = ctypes_secp256k1.pedersen_blind_generator_blind_sum
        values = [7, 3, 4]
        abfs = [bytes([i]) * 32 for i in (1, 2, 3)]
        vbfs = [bytes([i]) * 32 for i in (4, 5, 6)]
        for num_inputs in (0, 1, 2):
            self.assertEqual(len(blind_sum(values, abfs, vbfs, num_inputs)), 32)
        for num_inputs in (-1, 3, 4, 2**64):
            with self.assertRaises(ValueError):
                blind_sum(values, abfs, vbfs, num_inputs)
        with self.assertRaises(ValueError):
            blind_sum([], [], [], 0)
        for gens, factors in ((abfs[:2], vbfs), (abfs, vbfs[:2]), (abfs * 2, vbfs)):
            with self.assertRaises(ValueError):
                blind_sum(values, gens, factors, 1)
        for i in range(3):
            for size in (0, 31, 33):
                bad = [b"\x09" * size]
                with self.assertRaises(ValueError):
                    blind_sum(values, abfs[:i] + bad + abfs[i + 1 :], vbfs, 1)
                with self.assertRaises(ValueError):
                    blind_sum(values, abfs, vbfs[:i] + bad + vbfs[i + 1 :], 1)

    def test_identity(self):
        """1 * G"""
        for secp256k1 in [py_secp256k1, ctypes_secp256k1]:
            answer = (
                b"0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179"
                b"8483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
            )
            one = 1
            bone = one.to_bytes(32, "big")
            g = secp256k1.ec_pubkey_create(bone)
            der = secp256k1.ec_pubkey_serialize(g, secp256k1.EC_UNCOMPRESSED)
            g_hex = hexlify(der)
            self.assertEqual(answer, g_hex)

    def test_cross(self):
        secret = b"5" * 32
        pub1 = ctypes_secp256k1.ec_pubkey_create(secret)
        pub2 = py_secp256k1.ec_pubkey_create(secret)
        self.assertEqual(pub1, pub2)
        der = ctypes_secp256k1.ec_pubkey_serialize(pub1)
        self.assertEqual(der, py_secp256k1.ec_pubkey_serialize(pub1))
        self.assertEqual(
            ctypes_secp256k1.ec_pubkey_parse(der), py_secp256k1.ec_pubkey_parse(der)
        )

        msg = b"7" * 32
        sig = ctypes_secp256k1.ecdsa_sign(msg, secret)
        self.assertEqual(sig, py_secp256k1.ecdsa_sign(msg, secret))

        # check that extra data is handled in the same way
        sig = ctypes_secp256k1.ecdsa_sign(msg, secret, None, b"1" * 32)
        self.assertEqual(sig, py_secp256k1.ecdsa_sign(msg, secret, None, b"1" * 32))

        compact = py_secp256k1.ecdsa_signature_serialize_compact(sig)
        der = py_secp256k1.ecdsa_signature_serialize_der(sig)
        self.assertEqual(
            compact, ctypes_secp256k1.ecdsa_signature_serialize_compact(sig)
        )
        self.assertEqual(der, ctypes_secp256k1.ecdsa_signature_serialize_der(sig))

        self.assertEqual(sig, ctypes_secp256k1.ecdsa_signature_parse_compact(compact))
        self.assertEqual(sig, py_secp256k1.ecdsa_signature_parse_compact(compact))
        self.assertEqual(sig, ctypes_secp256k1.ecdsa_signature_parse_der(der))
        self.assertEqual(sig, py_secp256k1.ecdsa_signature_parse_der(der))

        self.assertEqual(py_secp256k1.ecdsa_verify(sig, msg, pub1), True)
        self.assertEqual(ctypes_secp256k1.ecdsa_verify(sig, msg, pub1), True)

        self.assertEqual(py_secp256k1.ecdsa_verify(sig, b"a" * 32, pub1), False)
        self.assertEqual(ctypes_secp256k1.ecdsa_verify(sig, b"a" * 32, pub1), False)

        self.assertEqual(
            py_secp256k1.ec_privkey_add(secret, b"9" * 32),
            ctypes_secp256k1.ec_privkey_add(secret, b"9" * 32),
        )

        self.assertEqual(
            py_secp256k1.ec_pubkey_add(pub1, b"9" * 32),
            ctypes_secp256k1.ec_pubkey_add(pub1, b"9" * 32),
        )

    @skip_unless_backend(
        _SCHNORR_AVAILABLE,
        "ctypes backend missing schnorr symbols; skipping parity checks",
    )
    def test_schnorr(self):
        for i in range(1, 10):
            secret = bytes([i] * 32)
            pub1 = ctypes_secp256k1.ec_pubkey_create(secret)
            pub2 = py_secp256k1.ec_pubkey_create(secret)
            self.assertEqual(pub1, pub2)
            pub1, par = ctypes_secp256k1.xonly_pubkey_from_pubkey(pub1)
            pub2, par = py_secp256k1.xonly_pubkey_from_pubkey(pub2)
            self.assertEqual(pub1, pub2)
            msg = b"q" * 32

            # without aux data
            sig1 = ctypes_secp256k1.schnorrsig_sign(msg, secret)
            sig2 = py_secp256k1.schnorrsig_sign(msg, secret)
            self.assertEqual(sig1, sig2)

            # with aux data
            sig1 = ctypes_secp256k1.schnorrsig_sign(msg, secret, None, b"4" * 32)
            sig2 = py_secp256k1.schnorrsig_sign(msg, secret, None, b"4" * 32)
            self.assertEqual(sig1, sig2)

            self.assertTrue(ctypes_secp256k1.schnorrsig_verify(sig1, msg, pub1))
            self.assertTrue(py_secp256k1.schnorrsig_verify(sig2, msg, pub2))
            self.assertTrue(ctypes_secp256k1.schnorrsig_verify(sig2, msg, pub1))
            self.assertTrue(py_secp256k1.schnorrsig_verify(sig1, msg, pub2))

            self.assertFalse(ctypes_secp256k1.schnorrsig_verify(sig1, b"w" * 32, pub1))
            self.assertFalse(py_secp256k1.schnorrsig_verify(sig2, b"w" * 32, pub2))
            self.assertFalse(ctypes_secp256k1.schnorrsig_verify(sig2, b"w" * 32, pub1))
            self.assertFalse(py_secp256k1.schnorrsig_verify(sig1, b"w" * 32, pub2))

            self.assertEqual(
                ctypes_secp256k1.keypair_create(secret),
                py_secp256k1.keypair_create(secret),
            )

    @skip_unless_backend(
        _RECOVERY_AVAILABLE,
        "ctypes backend missing recovery symbols; skipping parity checks",
    )
    def test_recovery(self):
        secret = b"1" * 32
        msg = b"2" * 32
        sig = ctypes_secp256k1.ecdsa_sign_recoverable(msg, secret)
        sig2 = py_secp256k1.ecdsa_sign_recoverable(msg, secret)
        self.assertEqual(sig, sig2)

        # signature (r,s) = (4,4), which can be recovered with all 4 recids.
        sig = (b"\x04" + b"\x00" * 31) * 2
        for i in range(4):
            pub = ctypes_secp256k1.ecdsa_recover(sig + bytes([i]), msg)
            pub2 = py_secp256k1.ecdsa_recover(sig + bytes([i]), msg)
            self.assertEqual(pub, pub2)

    @skip_unless_backend(
        _RECOVERY_AVAILABLE,
        "ctypes backend missing recovery symbols; skipping parity checks",
    )
    def test_recovery_ids_are_checked(self):
        # libsecp256k1 takes the recovery ids 0 to 3: its illegal argument
        # callback aborted the process for others, and recovering used the
        # last two bits of a larger id. The pure-Python backend accepted 4.
        msg, secret = b"2" * 32, b"1" * 32
        for secp256k1 in (ctypes_secp256k1, py_secp256k1):
            sig = secp256k1.ecdsa_sign_recoverable(msg, secret)
            compact, recid = secp256k1.ecdsa_recoverable_signature_serialize_compact(
                sig
            )
            parsed = secp256k1.ecdsa_recoverable_signature_parse_compact(compact, recid)
            self.assertEqual(parsed, sig)
            for bad in (-1, 4, 5, 255):
                with self.assertRaises(ValueError):
                    secp256k1.ecdsa_recoverable_signature_parse_compact(compact, bad)
            for bad in (4, 5, 255):
                with self.assertRaises(ValueError):
                    secp256k1.ecdsa_recover(sig[:64] + bytes([bad]), msg)

    @skip_unless_backend(
        _RECOVERY_AVAILABLE,
        "ctypes backend missing recovery symbols; skipping parity checks",
    )
    def test_recovery_id_is_returned_as_an_int(self):
        # libsecp256k1 writes the recovery id through an int pointer. The binding
        # gave it a 1-byte bytes object, which the int overran; only on a
        # little-endian host did the first byte hold the id.
        binding = _CTYPES_SECP.secp256k1_ecdsa_recoverable_signature_serialize_compact
        self.assertEqual(binding.argtypes[2], ctypes.POINTER(ctypes.c_int))
        sig = ctypes_secp256k1.ecdsa_sign(b"2" * 32, b"1" * 32)
        compact = ctypes_secp256k1.ecdsa_signature_serialize_compact(sig)
        for recid in range(4):
            rsig = ctypes_secp256k1.ecdsa_recoverable_signature_parse_compact(
                compact, recid
            )
            self.assertEqual(
                ctypes_secp256k1.ecdsa_recoverable_signature_serialize_compact(rsig),
                (compact, recid),
            )

    def test_negating_an_invalid_secret(self):
        # libsecp256k1 refuses to negate a secret of 0 or n or more. The ctypes
        # backend ignored that and returned the secret 0; the pure-Python
        # backend returned n or 0, or raised OverflowError.
        n = SECP256K1_ORDER
        for secp256k1 in (ctypes_secp256k1, py_secp256k1):
            negated = secp256k1.ec_privkey_negate((1).to_bytes(32, "big"))
            self.assertEqual(negated, (n - 1).to_bytes(32, "big"))
            for secret in (0, n, n + 1, 2**256 - 1):
                with self.assertRaises(ValueError):
                    secp256k1.ec_privkey_negate(secret.to_bytes(32, "big"))

    @skip_unless_backend(
        _SCHNORR_AVAILABLE,
        "ctypes backend missing schnorr symbols; skipping parity checks",
    )
    def test_signing_extra_data_is_32_bytes(self):
        # libsecp256k1 reads 32 bytes of extra data for RFC6979 and of
        # auxiliary randomness for BIP340 from any pointer it gets. The ctypes
        # backend passed b"" to ecdsa_sign(), and any length to
        # schnorrsig_sign(), so libsecp256k1 read past the buffer.
        secret, msg = sha256(b"secret").digest(), sha256(b"msg").digest()
        extra = sha256(b"extra").digest()
        for name in ("ecdsa_sign", "schnorrsig_sign"):
            c = getattr(ctypes_secp256k1, name)
            p = getattr(py_secp256k1, name)
            # the pure-Python backend checks BIP340's and libsecp256k1's
            # results through the parity and vector tests
            self.assertEqual(c(msg, secret), p(msg, secret))
            self.assertEqual(c(msg, secret, None, extra), p(msg, secret, None, extra))
            for bad in (b"", extra[:1], extra[:31], extra + b"\x00"):
                with self.assertRaises(ValueError, msg=(name, len(bad))):
                    c(msg, secret, None, bad)
