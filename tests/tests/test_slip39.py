"""SLIP-0039 tests. python-shamir-mnemonic's test vectors are read from
data/vectors, see its README.md."""

from binascii import unhexlify
from embit.bip32 import HDKey
from embit.slip39 import (
    Share,
    ShareSet,
)
from unittest import TestCase

from .vectors import slip39


def recover(mnemonics):
    # SLIP-0039: "The passphrase "TREZOR" is used for all valid sets"
    return ShareSet([Share.parse(m) for m in mnemonics]).recover(b"TREZOR")


class Slip39Test(TestCase):
    # slip39() gives (description, mnemonics, secret, xprv); secret and xprv
    # are empty for the invalid ones. The tests read them, so that
    # MicroPython frees them after each one.

    def test_every_vector_is_read(self):
        vectors = slip39()
        self.assertEqual(len(vectors), 45)
        self.assertEqual(len([v for v in vectors if v[2]]), 15)

    def test_vectors(self):
        extendable = 0
        for description, mnemonics, secret, xprv in slip39():
            if "extendable" in description.lower():
                # embit doesn't support extendable backups (vectors 42 to
                # 45): they fail, and this test must change when they pass
                extendable += 1
                with self.assertRaises(ValueError):
                    recover(mnemonics)
                continue
            if not secret:
                with self.assertRaises(ValueError):
                    recover(mnemonics)
                continue
            master_secret = recover(mnemonics)
            self.assertEqual(master_secret, unhexlify(secret), description)
            self.assertEqual(
                HDKey.from_seed(master_secret).to_base58(), xprv, description
            )
        self.assertEqual(extendable, 4)

    def test_split(self):
        secret = unhexlify("7c3397a292a5941682d7a4ae2d898d11")
        for k, n in ((2, 3), (3, 5), (5, 5), (9, 9), (13, 15)):
            share_data = ShareSet.split_secret(secret, k, n)
            self.assertEqual(secret, ShareSet.interpolate(255, share_data[:k]))

    def test_generate(self):
        test_cases = [
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
        ]
        for bip39_mnemonic in test_cases:
            passphrase = b"embittest"
            for k, n in ((2, 3), (3, 5), (5, 5), (9, 9), (13, 15), (2, 8)):
                slip39_mnemonics = ShareSet.generate_shares(
                    bip39_mnemonic, k, n, passphrase=passphrase, exponent=2
                )
                self.assertEqual(
                    ShareSet.recover_mnemonic(slip39_mnemonics[:k], passphrase),
                    bip39_mnemonic,
                )

    def test_deterministic(self):
        arr = ShareSet.generate_shares(
            "abandon " * 11 + "about",
            2,
            3,
            passphrase=b"qwe",
            exponent=1,
            randint=lambda v1, v2: 7,  # very non-random rng
        )
        self.assertEqual(
            arr,
            [
                "academic discuss acrobat leader ambition human stay item benefit ladle endless season empty install reaction jewelry adapt lift idea victim",
                "academic discuss beard leader beaver argue geology ivory muscle prisoner forward aluminum sugar float ancient daisy legs verify railroad general",
                "academic discuss ceramic leader dragon preach pipeline shelter branch roster away envy resident crazy payroll staff adapt crush closet burning",
            ],
        )
