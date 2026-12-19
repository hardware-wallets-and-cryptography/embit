"""Regression tests for malformed input, found by review and by test_fuzz.py.

Each test names the defect it covers. Before its fix every input here raised
an exception outside the error contract (EmbitError or ValueError), hung or
returned an unusable value.
"""
from binascii import hexlify, unhexlify
from unittest import TestCase
from embit import base58, bech32, ec
from embit.bip32 import HARDENED_INDEX, HDError, HDKey, detect_version, parse_path
from embit.networks import NETWORKS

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

    def test_derivation_depth_and_index(self):
        """D12: depth 256 raised ValueError from bytes([256]), only after
        the child key was computed; a negative index raised OverflowError."""
        key = HDKey.from_base58(XPUB)
        key.depth = 254
        child = key.child(7)
        self.assertEqual(child.depth, 255)
        for parent in (child, HDKey.parse(child.serialize())):
            with self.assertRaises(HDError):
                parent.child(0)
            with self.assertRaises(HDError):
                parent.derive([0])
        for index in (-1, 2**32):
            with self.assertRaises(HDError):
                key.child(index)

    def test_detect_version_of_an_empty_path(self):
        """TypeError from detect_version() for an empty path without a network."""
        # nothing to detect: the default version of the main network, which
        # BIP32 gives as 0488ade4 for private and 0488b21e for public keys
        for path in ("m", []):
            self.assertEqual(detect_version(path), unhexlify("0488ade4"))
            self.assertEqual(
                detect_version(path, default="xpub"), unhexlify("0488b21e")
            )
            self.assertEqual(
                detect_version(path, network=NETWORKS["test"]), unhexlify("04358394")
            )