"""BIP32 tests. BIP32's test vectors are read from data/vectors, see its
README.md."""

from binascii import unhexlify
from embit.bip32 import HDKey, HDError
from embit.ec import ECError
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
