"""BIP85 tests. BIP85's test cases are read from data/vectors, see its
README.md."""

from unittest import TestCase
from embit import bip85, bip32
from binascii import hexlify, unhexlify

from .vectors import bip85 as bip85_cases, bip85_path

# every case of BIP85 has this root key, see test_every_case_is_read
ROOT = bip32.HDKey.from_string(bip85_cases()[0]["MASTER BIP32 ROOT KEY"])
LANGUAGES = {0: bip85.LANGUAGES.ENGLISH}


def cases(app_index):
    """The cases of an application, with the indexes of their paths after
    the application number. The tests read them, so that MicroPython frees
    them after each one."""
    for case in bip85_cases():
        path = bip85_path(case["PATH"])
        if path[0] == app_index:
            yield case, path[1:]


class Bip85Test(TestCase):

    def test_every_case_is_read(self):
        self.assertEqual(len(bip85_cases()), 14)
        for case in bip85_cases():
            self.assertEqual(case["MASTER BIP32 ROOT KEY"], ROOT.to_string())
        self.assertEqual(
            [len(list(cases(app))) for app in (0, 39, 2, 32, 128169)], [2, 3, 1, 1, 1]
        )

    def test_derive_entropy(self):
        """Every case's entropy, also of the applications embit doesn't
        have. The BIP shows only the bytes that are used: the first ones,
        but for XPRV the private key, the last 32."""
        for case in bip85_cases():
            path = bip85_path(case["PATH"])
            entropy = bip85.derive_entropy(ROOT, path[0], path[1:])
            expected = case["DERIVED ENTROPY"]
            if path[0] == 32:
                entropy = entropy[32:]
            self.assertEqual(hexlify(entropy[: len(expected) // 2]).decode(), expected)
            if "DERIVED KEY" in case:
                key = ROOT.derive([0x80000000 + i for i in [83696968] + path])
                self.assertEqual(hexlify(key.secret).decode(), case["DERIVED KEY"])

    def test_derive_entropy_full(self):
        """The full 64 bytes, which the BIP doesn't show for these."""
        for app_index, path, expected in [
            (
                39,
                [0, 12, 0],
                unhexlify(
                    "6250b68daf746d12a24d58b4787a714bf1b58d69e4c2a466276fb16fe93dc52b6fac6b756894072241447cad56f6405ee326dbb473d2f5e943543590082927c0"
                ),
            ),
            (
                2,
                [0],
                unhexlify(
                    "7040bb53104f27367f317558e78a994ada7296c6fde36a364e5baf206e502bb1f988080b7dd814e7ae7d6d83edbb6689886a560e165f4a740877cdf3beecacf8"
                ),
            ),
            (
                32,
                [0],
                unhexlify(
                    "52405cd0dd21c5be78314a7c1a3c65ffd8d896536cc7dee3157db5824f0c92e2ead0b33988a616cf6a497f1c169d9e92562604e38305ccd3fc96f2252c177682"
                ),
            ),
        ]:
            result = bip85.derive_entropy(ROOT, app_index, path)
            self.assertEqual(result, expected)

    def test_derive_entropy_fail_path_ge_hardened_index(self):
        with self.assertRaises(ValueError) as exc:
            bip85.derive_entropy(ROOT, 39, [bip32.HARDENED_INDEX + 1])
        self.assertEqual(str(exc.exception), "Path elements must be less than 2^31")

    def test_bip39(self):
        for case, (lang, num_words, index) in cases(39):
            self.assertEqual(
                bip85.derive_mnemonic(ROOT, num_words, index, language=LANGUAGES[lang]),
                case["DERIVED BIP39 MNEMONIC"],
            )

    def test_bip39_fail_num_words(self):
        cases = [
            (11, 0, bip85.LANGUAGES.ENGLISH),
            (13, 0, bip85.LANGUAGES.ENGLISH),
            (15, 0, bip85.LANGUAGES.ENGLISH),
            (17, 0, bip85.LANGUAGES.ENGLISH),
            (19, 0, bip85.LANGUAGES.ENGLISH),
            (21, 0, bip85.LANGUAGES.ENGLISH),
            (23, 0, bip85.LANGUAGES.ENGLISH),
            (25, 0, bip85.LANGUAGES.ENGLISH),
        ]

        for num_words, index, lang in cases:
            with self.assertRaises(ValueError) as exc:
                bip85.derive_mnemonic(ROOT, num_words, index, language=lang)
            self.assertEqual(str(exc.exception), "Number of words must be 12, 18 or 24")

    def test_wif(self):
        for case, (idx,) in cases(2):
            self.assertEqual(bip85.derive_wif(ROOT, idx).wif(), case["DERIVED WIF"])

    def test_xprv(self):
        for case, (idx,) in cases(32):
            self.assertEqual(
                bip85.derive_xprv(ROOT, idx).to_string(), case["DERIVED XPRV"]
            )

    def test_hex(self):
        for case, (num_bytes, idx) in cases(128169):
            self.assertEqual(
                bip85.derive_hex(ROOT, num_bytes, idx),
                unhexlify(case["DERIVED ENTROPY"]),
            )

    def test_hex_fail_num_bytes_ge_64(self):
        for num_bytes in [65, 100, 1000, 10000]:
            with self.assertRaises(ValueError) as exc:
                bip85.derive_hex(ROOT, num_bytes, 1)
            self.assertEqual(str(exc.exception), "Number of bytes must not exceed 64")

    def test_hex_fail_num_bytes_le_16(self):
        for num_bytes in [15, 14, 10, 0]:
            with self.assertRaises(ValueError) as exc:
                bip85.derive_hex(ROOT, num_bytes, 2)
            self.assertEqual(str(exc.exception), "Number of bytes must be at least 16")
