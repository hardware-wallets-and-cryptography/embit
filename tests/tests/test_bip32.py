"""BIP32 tests. BIP32's test vectors are read from data/vectors, see its
README.md."""

from binascii import unhexlify
from embit.bip32 import HARDENED_INDEX, HDKey, HDError, detect_version
from embit.ec import ECError, PublicKey
from embit.networks import NETWORKS
from unittest import TestCase

from .vectors import bip32

# the error each invalid key of vector 5 raises, by the reason the BIP gives
ERRORS = {
    "pubkey version / prvkey mismatch": HDError,
    "prvkey version / pubkey mismatch": HDError,
    "invalid pubkey prefix 04": ECError,
    "invalid prvkey prefix 04": ECError,
    "invalid pubkey prefix 01": ECError,
    "invalid prvkey prefix 01": ECError,
    "zero depth with non-zero parent fingerprint": HDError,
    "zero depth with non-zero index": HDError,
    "unknown extended key version": HDError,
    "private key 0 not in 1..n-1": ECError,
    "private key n not in 1..n-1": ECError,
    "invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007": ECError,
    "invalid checksum": ValueError,
}


class Bip32Test(TestCase):
    # bip32() gives (seed, path, xpub, xprv) for vectors 1 to 4 and
    # (key, reason) for vector 5. The tests read them, so that MicroPython
    # frees them after each one.

    def test_every_vector_is_read(self):
        chains, invalid = bip32()
        self.assertEqual(len(chains), 17)
        self.assertEqual(len(invalid), 16)

    def test_bip32_derive(self):
        for seed, path, exp_xpub, exp_xprv in bip32()[0]:
            root_xprv = HDKey.from_seed(unhexlify(seed))
            act_xprv = root_xprv.derive(path)
            act_xpub = act_xprv.to_public()
            self.assertTrue(root_xprv.is_private)
            self.assertTrue(act_xprv.is_private)
            self.assertEqual(act_xprv.to_base58(), exp_xprv)
            self.assertEqual(act_xpub.to_base58(), exp_xpub)
            self.assertEqual(
                act_xpub.derive([10, 20]), act_xprv.derive([10, 20]).to_public()
            )

    def test_from_base58_errors(self):
        for inv_xkey, reason in bip32()[1]:
            with self.assertRaises(ERRORS[reason]):
                HDKey.from_base58(inv_xkey)

    def test_identity(self):
        # every key of vectors 1 to 4
        chains = bip32()[0]
        xkeys = [v[2] for v in chains] + [v[3] for v in chains]
        for data in xkeys:
            xkey_bytes = (HDKey.from_base58(data)).serialize()
            self.assertEqual((HDKey.parse(xkey_bytes)).to_base58(), data)

    def test_public_key_rules(self):
        """An HD public key is compressed, has no secret, can't sign and
        can't derive hardened children (BIP32: CKDpub fails for them)."""
        root = HDKey.from_seed(bytes(64))
        xpub = root.to_public()
        # without a version a public key gets the main network's xpub
        built = HDKey(xpub.key, xpub.chain_code)
        self.assertEqual(built.to_base58(), xpub.to_base58())
        self.assertTrue(built.get_public_key() is xpub.key)
        with self.assertRaises(HDError):
            HDKey(PublicKey.parse(xpub.key.sec(compressed=False)), xpub.chain_code)
        with self.assertRaises(HDError):
            xpub.secret
        with self.assertRaises(HDError):
            xpub.to_public()
        with self.assertRaises(HDError):
            xpub.sign(bytes(32))
        with self.assertRaises(HDError):
            xpub.schnorr_sign(bytes(32))
        for index in (0, HARDENED_INDEX):
            with self.assertRaises(HDError):
                xpub.child(index, hardened=True)
        with self.assertRaises(HDError):
            xpub.child(HARDENED_INDEX)

    def test_hardened_flag(self):
        """child(i, hardened=True) is child(i + 2^31) for i below 2^31."""
        root = HDKey.from_seed(bytes(64))
        for index in (0, 1, HARDENED_INDEX - 1):
            hardened = root.child(index, hardened=True)
            self.assertEqual(hardened, root.child(index + HARDENED_INDEX))
            self.assertEqual(hardened.child_number, index + HARDENED_INDEX)
        self.assertEqual(
            root.child(HARDENED_INDEX, hardened=True), root.child(HARDENED_INDEX)
        )

    def test_sign_and_verify(self):
        """The private key signs; both it and its public key verify."""
        xprv = HDKey.from_seed(bytes(64)).derive("m/84h/0h/0h/0/0")
        xpub = xprv.to_public()
        msg = bytes(range(32))
        other = bytes(range(1, 33))
        sig = xprv.sign(msg)
        ssig = xprv.schnorr_sign(msg)
        for key in (xprv, xpub):
            self.assertTrue(key.verify(sig, msg))
            self.assertFalse(key.verify(sig, other))
            self.assertTrue(key.schnorr_verify(ssig, msg))
            self.assertFalse(key.schnorr_verify(ssig, other))

    def test_explicit_versions(self):
        """to_base58() and to_public() take a version; to_public() needs one
        when the private version is no network's."""
        root = HDKey.from_seed(bytes(64))
        tprv = NETWORKS["test"]["xprv"]
        self.assertEqual(root.to_base58(version=tprv)[:4], "tprv")
        self.assertEqual(root.serialize(version=tprv)[:4], tprv)
        self.assertEqual(
            root.to_public(version=NETWORKS["test"]["xpub"]).to_base58()[:4], "tpub"
        )
        # a version next to xprv's still reads "xprv" but is no network's
        version = bytearray(NETWORKS["main"]["xprv"])
        version[3] += 1
        odd = HDKey(root.key, root.chain_code, version=bytes(version))
        self.assertEqual(odd.to_base58()[:4], "xprv")
        with self.assertRaises(HDError):
            odd.to_public()
        self.assertEqual(
            odd.to_public(version=NETWORKS["main"]["xpub"]), root.to_public()
        )

    def test_detect_version(self):
        """detect_version() picks SLIP-132's version for BIP84, BIP49 and
        BIP48 paths, and the test network for coin type 1."""
        root = HDKey.from_seed(bytes(64))
        xpub = root.to_public()
        for path, prefix in (
            ("m/84h/0h/0h", "z"),
            ("m/84h/1h/0h", "v"),
            ("m/49h/0h/0h", "y"),
            ("m/49h/1h/0h", "u"),
            ("m/48h/0h/0h/2h", "Z"),
            ("m/48h/0h/0h/1h", "Y"),
            ("m/48h/1h/0h/2h", "V"),
            ("m/48h/1h/0h/1h", "U"),
            ("m/48h/0h", "x"),  # too short for a BIP48 script type
            ("m/48h/0h/0h/3h", "x"),
            ("m/44h/0h/0h", "x"),
            ("m/44h/1h/0h", "t"),
        ):
            self.assertEqual(
                root.to_base58(version=detect_version(path))[:4], prefix + "prv"
            )
            self.assertEqual(
                xpub.to_base58(version=detect_version(path, default="xpub"))[:4],
                prefix + "pub",
            )
        # an explicit network wins over the coin type
        version = detect_version("m/84h/1h/0h", network=NETWORKS["main"])
        self.assertEqual(root.to_base58(version=version)[:4], "zprv")
