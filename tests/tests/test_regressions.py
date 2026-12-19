"""Regression tests for malformed input, found by review and by test_fuzz.py.

Each test names the defect it covers. Before its fix every input here raised
an exception outside the error contract (EmbitError or ValueError), hung or
returned an unusable value.
"""
from unittest import TestCase
from embit import base58, bech32, ec
from embit.bip32 import HARDENED_INDEX, HDError, HDKey, detect_version, parse_path

XPUB = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Ru"
    "pje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)


class RegressionTest(TestCase):
    def test_hdkey_short_input(self):
        """D4: IndexError for an extended key shorter than 78 bytes."""
        raw = base58.decode_check(XPUB)
        self.assertEqual(HDKey.parse(raw).to_base58(), XPUB)
        for n in range(len(raw)):
            with self.assertRaises(HDError):
                HDKey.parse(raw[:n])
            with self.assertRaises(HDError):
                HDKey.from_base58(base58.encode_check(raw[:n]))