from binascii import hexlify
from unittest import TestCase
import sys
from embit import base58
from embit.ec import ECError, PublicKey, PrivateKey, Signature, secp256k1
from embit.networks import NETWORKS
from io import BytesIO

if sys.implementation.name == "micropython":
    print("[tests] ECC backend: micropython integrated secp256k1")
elif hasattr(secp256k1, "_secp"):
    library_path = getattr(secp256k1._secp, "_name", "<unknown>")
    print("[tests] ECC backend: system libsecp256k1 via ctypes (%s)" % library_path)
else:
    print("[tests] ECC backend: pure-Python fallback (no system libsecp256k1)")


class ECCTest(TestCase):
    def test_identity(self):
        """1 * G"""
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

    def test_grind(self):
        pk = PrivateKey(b"1" * 32)
        msgs = [bytes([i] * 32) for i in range(255)]
        for msg in msgs:
            sig = pk.sign(msg)
            der = sig.serialize()
            # low R is grinded
            self.assertTrue(len(der) <= 70)

    def test_pubkeys(self):
        valid_keys = [
            (
                b"1" * 32,
                True,
                "036930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82",
            ),
            (
                b"\x00" * 31 + b"\x01",
                False,
                (
                    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179"
                    "8483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
                ),
            ),
        ]
        pub2 = PublicKey.from_string(
            "026930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82"
        )
        for secret, compressed, sec in valid_keys:
            priv = PrivateKey(secret, compressed=compressed)
            pub = priv.get_public_key()
            # check str works
            str(priv)
            str(pub)
            self.assertEqual(str(pub), sec)
            self.assertEqual(pub, PublicKey.from_string(sec))
            pub.compressed = not pub.compressed
            # compressed and uncompressed are considered different now
            self.assertFalse(pub == PublicKey.from_string(sec))
            s = BytesIO()
            self.assertEqual(pub.write_to(s), 33 + 32 * int(not pub.compressed))
            self.assertEqual(priv.write_to(s), 32)
            # round trip
            self.assertEqual(PrivateKey.parse(priv.serialize()), priv)
            self.assertEqual(PublicKey.parse(pub.serialize()), pub)
            # sign random message
            msg = b"5" * 32
            sig = priv.sign(msg)
            self.assertTrue(pub.verify(sig, msg))
            # round trip
            self.assertEqual(Signature.parse(sig.serialize()), sig)
            # checks of the operators
            self.assertEqual(priv < pub, priv.sec() < pub.sec())
            self.assertEqual(priv > pub, priv.sec() > pub.sec())
            self.assertEqual(pub2 < pub, pub2 < priv)
            self.assertEqual(pub2 > pub, pub2 > priv)
            self.assertEqual(priv, priv)
            self.assertEqual(pub, pub)
            self.assertEqual(str(priv), priv.wif())
            self.assertEqual(str(priv), priv.to_base58())
            hash(priv)
            hash(pub)

    def test_secret_is_checked(self):
        """A secret must be 32 bytes and in [1, n-1]."""
        for length in (0, 31, 33):
            with self.assertRaises(ECError):
                PrivateKey(b"\x01" * length)
        with self.assertRaises(ECError):
            PrivateKey(b"\x00" * 32)
        self.assertEqual(PrivateKey(b"\x01" * 32).secret, b"\x01" * 32)

    def test_wif_round_trips(self):
        """wif() writes prefix, secret and flag; from_wif() reads them back."""
        secret = bytes(range(1, 33))
        for net in ("main", "test"):
            prefix = NETWORKS[net]["wif"]
            for compressed, flag in ((True, b"\x01"), (False, b"")):
                key = PrivateKey(secret, compressed, NETWORKS[net])
                wif = key.wif()
                self.assertEqual(base58.decode_check(wif), prefix + secret + flag)
                for parsed in (PrivateKey.from_wif(wif), PrivateKey.from_base58(wif)):
                    self.assertEqual(parsed.secret, secret)
                    self.assertEqual(parsed.compressed, compressed)
                    self.assertEqual(parsed.network["wif"], prefix)
                    self.assertEqual(parsed.wif(), wif)
        # the network argument overrides the key's network
        key = PrivateKey(secret, network=NETWORKS["main"])
        for net in ("main", "test"):
            payload = NETWORKS[net]["wif"] + secret + b"\x01"
            self.assertEqual(base58.decode_check(key.wif(NETWORKS[net])), payload)
            self.assertEqual(key.to_base58(NETWORKS[net]), key.wif(NETWORKS[net]))

    def test_wif_errors(self):
        """from_wif() refuses wrong lengths, compression flags and secrets."""
        secret = bytes(range(1, 33))
        prefix = NETWORKS["main"]["wif"]
        for payload in (
            secret[:31],  # 31 key bytes
            secret + b"\x01\x01",  # 34 key bytes
            secret + b"\x02",  # wrong compression flag
            secret + b"\x00",
            b"\x00" * 32,  # zero secret
            b"\x00" * 32 + b"\x01",
        ):
            with self.assertRaises(ECError):
                PrivateKey.from_wif(base58.encode_check(prefix + payload))

    def test_private_key_verifies_its_signatures(self):
        """PrivateKey.verify() and schnorr_verify() use its public key."""
        key = PrivateKey(bytes(range(1, 33)))
        msg = bytes(range(32))
        other = bytes(range(1, 33))
        sig = key.sign(msg)
        self.assertTrue(key.verify(sig, msg))
        self.assertFalse(key.verify(sig, other))
        self.assertEqual(key.verify(sig, msg), key.get_public_key().verify(sig, msg))
        ssig = key.schnorr_sign(msg)
        self.assertTrue(key.schnorr_verify(ssig, msg))
        self.assertFalse(key.schnorr_verify(ssig, other))
