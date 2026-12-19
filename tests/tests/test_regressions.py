"""Regression tests for malformed input, found by review and by test_fuzz.py.

Each test names the defect it covers. Before its fix every input here raised
an exception outside the error contract (EmbitError or ValueError), hung or
returned an unusable value.
"""
from binascii import hexlify, unhexlify
from unittest import TestCase

from embit import base58, bech32, ec
from embit.base import EmbitBase, EmbitError
from embit.bip32 import HARDENED_INDEX, HDError, HDKey, detect_version, parse_path
from embit.descriptor import Descriptor
from embit.networks import NETWORKS
from embit.script import Witness, p2wpkh
from embit.script import address_to_scriptpubkey
from embit.slip39 import Share, ShareSet, rs1024_create_checksum
from embit.wordlists.slip39 import SLIP39_WORDS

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

    def test_signature_short_input(self):
        """ec.Signature.read_from() indexed a short read: IndexError."""
        sig = ec.PrivateKey(b"\x11" * 32).sign(b"\x22" * 32).serialize()
        self.assertEqual(ec.Signature.parse(sig).serialize(), sig)
        for n in range(len(sig)):
            with self.assertRaises((ec.ECError, ValueError)):
                ec.Signature.parse(sig[:n])
        for n in (0, 1):
            with self.assertRaises(ec.ECError):
                ec.Signature.parse(sig[:n])

    def test_base58_address_prefix_and_length(self):
        """D8: unknown prefixes returned None, any payload length went into
        the script."""
        h = bytes(range(20))
        for prefix, script in ((b"\x00", "76a914%s88ac"), (b"\xc4", "a914%s87")):
            addr = base58.encode_check(prefix + h)
            sc = address_to_scriptpubkey(addr)
            self.assertEqual(hexlify(sc.data).decode(), script % hexlify(h).decode())
            for payload in (prefix, prefix + h[:5], prefix + h + b"\x00"):
                with self.assertRaises(EmbitError):
                    address_to_scriptpubkey(base58.encode_check(payload))
        # Litecoin's p2pkh prefix and an empty payload
        for payload in (b"\x30" + h, b""):
            with self.assertRaises(EmbitError):
                address_to_scriptpubkey(base58.encode_check(payload))

    def test_uppercase_bech32_address(self):
        """BIP173 allows all-uppercase addresses; they were rejected because
        the human-readable part was compared in upper case."""
        for addr, script in (
            (
                "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                "0014751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            (
                "TB1QRP33G0Q5C5TXSP9ARYSRX4K6ZDKFS4NCE4XJ0GDCCCEFVPYSXF3Q0SL5K7",
                "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
            ),
        ):
            for s in (addr, addr.lower()):
                self.assertEqual(
                    hexlify(address_to_scriptpubkey(s).data).decode(), script
                )
            # mixed case stays invalid
            with self.assertRaises(EmbitError):
                address_to_scriptpubkey(addr[:3].lower() + addr[3:])

    def test_bech32_address_network(self):
        """A bech32 address whose human-readable part belongs to no known
        network, like BIP173's and BIP350's tc1 vectors, returned a script."""
        for ver, prog, prefix in (
            (0, bytes(range(20)), "0014"),
            (1, bytes(range(32)), "5120"),
        ):
            script = prefix + hexlify(prog).decode()
            for hrp in ("bc", "tb", "bcrt"):
                sc = address_to_scriptpubkey(bech32.encode(hrp, ver, prog))
                self.assertEqual(hexlify(sc.data).decode(), script)
            # HRPs of other networks: BIP173's invalid example, Litecoin and "ex"
            for hrp in ("tc", "ltc", "ex"):
                with self.assertRaises(EmbitError):
                    address_to_scriptpubkey(bech32.encode(hrp, ver, prog))

    def test_slip39_share_length(self):
        """Shares with a valid checksum but too few words raised IndexError,
        more than 8 bits of padding were accepted and bad padding raised
        SyntaxError."""
        share = (
            "duckling enlarge academic academic agency result length solution "
            "fridge kidney coal piece deal husband erode duke ajar critical "
            "decision keyboard"
        )
        self.assertEqual(Share.parse(share).mnemonic(), share)
        data = [SLIP39_WORDS.index(w) for w in share.split()[:-3]]

        def mnemonic(data):
            indices = data + rs1024_create_checksum(b"shamir", data)
            return " ".join(SLIP39_WORDS[i] for i in indices)

        for bad in (
            [],
            data[:4],
            data[:-1],
            # a zero word: valid padding bits, but 12 of them
            data[:4] + [0] + data[4:],
            # a non-zero padding bit
            data[:4] + [data[4] | 512] + data[5:],
        ):
            with self.assertRaises(ValueError):
                Share.parse(mnemonic(bad))

    def test_slip39_share_set(self):
        """An empty share list and a group index at or above the group count
        raised IndexError; shares of different secrets raised TypeError."""
        share = Share.parse(
            "duckling enlarge academic academic agency result length solution "
            "fridge kidney coal piece deal husband erode duke ajar critical "
            "decision keyboard"
        )
        with self.assertRaises(ValueError):
            ShareSet.recover_mnemonic([])
        # 1-of-1 group 5 of a 1-of-2 group split: a valid x coordinate
        moved = Share(
            share.share_bit_length, share.id, share.exponent, 5, 1, 2, 0, 1, share.value
        )
        self.assertEqual(
            ShareSet.recover_mnemonic([moved.mnemonic()]),
            ShareSet.recover_mnemonic([share.mnemonic()]),
        )
        other = Share(
            share.share_bit_length,
            share.id ^ 1,
            share.exponent,
            1,
            2,
            2,
            0,
            1,
            share.value,
        )
        mine = Share(
            share.share_bit_length, share.id, share.exponent, 0, 2, 2, 0, 1, share.value
        )
        with self.assertRaises(ValueError):
            ShareSet.recover_mnemonic([mine.mnemonic(), other.mnemonic()])

    def test_slip39_share_without_padding(self):
        """mnemonic() added 10 bits of padding to 160-bit shares, which need
        none, and produced 24 words that don't parse back."""
        data = [5, 6, 7, 8] + [i * 37 % 1024 for i in range(16)]
        share = " ".join(
            SLIP39_WORDS[i] for i in data + rs1024_create_checksum(b"shamir", data)
        )
        parsed = Share.parse(share)
        self.assertEqual(parsed.share_bit_length, 160)
        self.assertEqual(parsed.mnemonic(), share)
        self.assertEqual(Share.parse(parsed.mnemonic()).value, parsed.value)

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

    def test_wif_prefix_is_checked(self):
        """A WIF whose version byte is no network's parsed into a key without a
        network, whose wif(), and the to_string() of a descriptor holding it,
        raised TypeError."""
        secret = bytes(range(1, 33))
        for prefix in (b"\x00", b"\x81", b"\xff"):
            for flag in (b"", b"\x01"):
                wif = base58.encode_check(prefix + secret + flag)
                with self.assertRaises(ec.ECError):
                    ec.PrivateKey.from_wif(wif)
                with self.assertRaises(EmbitError):
                    Descriptor.from_string("wpkh(%s)" % wif)
        # the prefixes of the networks embit knows still parse and round trip
        for net in ("main", "test"):
            wif = ec.PrivateKey(secret, network=NETWORKS[net]).wif()
            self.assertEqual(ec.PrivateKey.from_wif(wif).wif(), wif)
            desc = "wpkh(%s)" % wif
            self.assertEqual(Descriptor.from_string(desc).to_string(), desc)

    def test_witness_is_hashable(self):
        """Witness.__hash__ hashed its list of items, so hash() of any witness
        raised TypeError, although equal witnesses compare equal."""
        a = Witness([b"", b"\x01" * 72, b"\x02" * 33])
        b = Witness.parse(a.serialize())
        self.assertFalse(a is b)
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertEqual(hash(Witness()), hash(Witness([])))
        self.assertEqual(len(set([a, b, Witness()])), 2)
        self.assertEqual({a: 1}[b], 1)