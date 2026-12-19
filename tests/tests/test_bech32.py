# Copyright (c) 2017 Pieter Wuille
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.


"""Reference tests for segwit adresses. BIP173's and BIP350's test vectors
are read from data/vectors, see its README.md."""

import binascii
import embit.bech32 as segwit_addr
from unittest import TestCase

from .vectors import bech32_lists, tt


def segwit_scriptpubkey(witver, witprog):
    """Construct a Segwit scriptPubKey for a given witness program."""
    return bytes([witver + 0x50 if witver else 0, len(witprog)] + witprog)


def _version(script):
    """The witness version of a valid address of a BIP, from "<tt>hex</tt>"."""
    op = binascii.unhexlify(tt(script))[0]
    return op - 0x50 if op else 0


# not in the BIPs
EXTRA_VALID_ADDRESS = [
    [
        "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6",
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ],
    [
        "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3xueyj",
        "00200000000000000000000000000000000000000000000000000000000000000000",
    ],
    [
        "bcrt1qft5p2uhsdcdc3l2ua4ap5qqfg4pjaqlp250x7us7a8qqhrxrxfsqseac85",
        "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260",
    ],
]

EXTRA_INVALID_ADDRESS = [
    # should use bech32m, but uses bech32
    "bc1pw2knldczhudzzydsns4lree0fafdfn4j4nw0e5xx82lhpfvuxmtqwl4cdu",
]


def bech32_vectors():
    """BIP173's and BIP350's strings and addresses, with the ones above:
    valid checksums, invalid checksums, valid addresses with their
    scriptPubKeys in hex, invalid addresses. Read in the tests, so that
    MicroPython frees them after each one."""
    bip173 = bech32_lists("bip-0173.mediawiki")
    bip350 = bech32_lists("bip-0350.mediawiki")
    valid_checksum = [s for s, _ in bip173["valid"] + bip350["valid"]]
    invalid_checksum = [s for s, _ in bip173["invalid"] + bip350["invalid"]]
    # BIP350 makes BIP173's addresses of witness version 1+ invalid
    valid_address = [
        [a, tt(s)] for a, s in bip173["valid addresses"] if not _version(s)
    ]
    valid_address += [[a, tt(s)] for a, s in bip350["valid addresses"]]
    valid_address += EXTRA_VALID_ADDRESS
    invalid_address = [a for a, _ in bip173["invalid addresses"]]
    invalid_address += [a for a, _ in bip350["invalid addresses"]]
    invalid_address += [a for a, s in bip173["valid addresses"] if _version(s)]
    invalid_address += EXTRA_INVALID_ADDRESS
    return valid_checksum, invalid_checksum, valid_address, invalid_address


INVALID_ADDRESS_ENC = [
    ("BC", 0, 20),
    ("bc", 0, 21),
    ("bc", 17, 32),
    ("bc", 1, 1),
    ("bc", 16, 41),
]


class Bech32Test(TestCase):
    """Unit test class for segwit addressess."""

    def test_every_vector_is_read(self):
        lists = bech32_vectors()
        self.assertEqual([len(v) for v in lists], [14, 26, 3 + 8 + 3, 10 + 15 + 3 + 1])

    def test_valid_checksum(self):
        """Test checksum creation and validation."""
        for test in bech32_vectors()[0]:
            enc, hrp, _ = segwit_addr.bech32_decode(test)
            self.assertIsNotNone(hrp)
            pos = test.rfind("1")
            test = test[: pos + 1] + chr(ord(test[pos + 1]) ^ 1) + test[pos + 2 :]
            enc, hrp, _ = segwit_addr.bech32_decode(test)
            self.assertIsNone(hrp)

    def test_invalid_checksum(self):
        """Test validation of invalid checksums."""
        for test in bech32_vectors()[1]:
            enc, hrp, _ = segwit_addr.bech32_decode(test)
            self.assertIsNone(hrp)

    def test_valid_address(self):
        """Test whether valid addresses decode to the correct output."""
        for address, hexscript in bech32_vectors()[2]:
            hrp = address.split("1")[0].lower()
            witver, witprog = segwit_addr.decode(hrp, address)
            self.assertIsNotNone(witver)
            scriptpubkey = segwit_scriptpubkey(witver, witprog)
            self.assertEqual(scriptpubkey, binascii.unhexlify(hexscript))
            addr = segwit_addr.encode(hrp, witver, witprog)
            self.assertEqual(address.lower(), addr)

    def test_invalid_address(self):
        """Test whether invalid addresses fail to decode."""
        for test in bech32_vectors()[3]:
            witver, _ = segwit_addr.decode("bc", test)
            self.assertIsNone(witver)
            witver, _ = segwit_addr.decode("tb", test)
            self.assertIsNone(witver)

    def test_invalid_address_enc(self):
        """Test whether address encoding fails on invalid input."""
        for hrp, version, length in INVALID_ADDRESS_ENC:
            code = segwit_addr.encode(hrp, version, [0] * length)
            self.assertIsNone(code)
