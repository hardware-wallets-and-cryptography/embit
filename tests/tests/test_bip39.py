"""BIP39 tests. python-mnemonic's English test vectors are read from
data/vectors, see its README.md."""

from binascii import hexlify, unhexlify
from embit.bip32 import HDKey
from embit.bip39 import (
    find_candidates,
    mnemonic_from_bytes,
    mnemonic_is_valid,
    mnemonic_to_bytes,
    mnemonic_to_seed,
)
from unittest import TestCase

from .vectors import bip39


class Bip39Test(TestCase):
    # bip39() gives (entropy, mnemonic, seed, xprv); the passphrase is
    # "TREZOR". The tests read them, so that MicroPython frees them after
    # each one.

    def test_every_vector_is_read(self):
        self.assertEqual(len(bip39()), 24)

    def test_bip39(self):
        for entropy, exp_mnemonic, hex_seed, xprv in bip39():
            act_mnemonic = mnemonic_from_bytes(unhexlify(entropy))
            seed = mnemonic_to_seed(act_mnemonic, password="TREZOR")
            act_xkey = HDKey.from_seed(seed)
            self.assertEqual(act_mnemonic, exp_mnemonic)
            self.assertTrue(mnemonic_is_valid(act_mnemonic))
            self.assertEqual(hexlify(mnemonic_to_bytes(act_mnemonic)).decode(), entropy)
            self.assertEqual(hexlify(seed).decode(), hex_seed)
            self.assertEqual(act_xkey.to_base58(), xprv)

    def test_invalid_length(self):
        invalid_length = [
            # not divisible by 3, too short, too long
            "panel trumpet seek bridge income piano history car flower aim loan accident embark canoe",
            "zoo " * 8 + "zebra",
            "zoo " * 26 + "valley",
        ]
        for words in invalid_length:
            self.assertFalse(mnemonic_is_valid(words))
            self.assertRaises(ValueError, mnemonic_to_bytes, words)

        invalid_length = [
            # not divisible by 4, too short, too long
            b"\x00" * 19,
            b"\x00" * 12,
            b"\x00" * 36,
        ]
        for entropy in invalid_length:
            self.assertRaises(ValueError, mnemonic_from_bytes, entropy)

    def test_invalid_word(self):
        words = "fljsafk minute glow ride mask ceiling old limb rookie discover cotton biology"
        self.assertFalse(mnemonic_is_valid(words))

    def test_invalid_checksum(self):
        words = (
            "ivory canyon lend simple system regret test cool clip foam answer abandon"
        )
        self.assertFalse(mnemonic_is_valid(words))

    def test_invalid_seed(self):
        seed = "0000000000000000000000000000000042"
        self.assertRaises(ValueError, lambda x: mnemonic_from_bytes(unhexlify(x)), seed)

    def test_spaces(self):
        """Test that mnemonic with leading / trailing / double spaces are invalid."""
        # valid mnemonic
        mnemonic = "abandon " * 11 + "about"
        self.assertTrue(mnemonic_is_valid(mnemonic))
        # leading / trailing space
        self.assertFalse(mnemonic_is_valid(" " + mnemonic))
        self.assertFalse(mnemonic_is_valid(mnemonic + " "))
        # double space
        mnemonic = "abandon " * 11 + " about"
        self.assertFalse(mnemonic_is_valid(mnemonic))
        # new line instead of space
        mnemonic = "abandon\n" * 11 + "about"
        self.assertFalse(mnemonic_is_valid(mnemonic))

    def test_find_candidates_happy(self):
        prefix = "a"
        exp_candidates = [
            "abandon",
            "ability",
            "able",
            "about",
            "above",
            "absent",
            "absorb",
            "abstract",
            "absurd",
            "abuse",
        ]
        self.assertEqual(find_candidates(prefix, 10), exp_candidates)

    def test_find_candidates_none(self):
        self.assertEqual(len(find_candidates("x")), 0)

    def test_fix_checksum(self):
        invalid_mnemonic = ("ghost " * 12).strip()
        self.assertRaises(ValueError, mnemonic_to_bytes, invalid_mnemonic)
        entropy = mnemonic_to_bytes(invalid_mnemonic, ignore_checksum=True)
        valid_mnemonic = mnemonic_from_bytes(entropy)
        self.assertEqual(valid_mnemonic, "ghost " * 11 + "gentle")

    def test_alternate_wordlist(self):
        # Spanish mnemonics validated via https://iancoleman.io/bip39/#spanish
        mnemonics = [
            (
                "título paso humano cañón enfado ropero hueco cromo blusa turno fideo glaciar verano baba gordo fila trance íntimo rotar gustar sombra revés laguna jardín",
                "bb0c5656117fd52d995dafca2d692974e74cb7c713c35871a0915d7bda6122694b2b67664113b198d2c1dd828195587c7dec8d6179f93d2157d6a11d8d0a949d",
            ),
            (
                "natural tóxico choque regreso norte tarta uña prisión bulto ángulo fervor nariz",
                "30affe746f3a81816739c2dacc3de426084482b729c7b592cee0ff2bdf73315943a5da8d8da4afd767f905d5ded4b0ab3a948d7eff9834fca5e8691a186fee20",
            ),
        ]
        from .data.bip39_es import WORDLIST as ES_WORDLIST

        for mnemonic, expected_seed in mnemonics:
            self.assertTrue(mnemonic_is_valid(mnemonic, wordlist=ES_WORDLIST))

            self.assertEqual(
                hexlify(mnemonic_to_seed(mnemonic, wordlist=ES_WORDLIST)).decode(),
                expected_seed,
            )

            self.assertEqual(
                mnemonic_from_bytes(
                    mnemonic_to_bytes(mnemonic, wordlist=ES_WORDLIST),
                    wordlist=ES_WORDLIST,
                ),
                mnemonic,
            )

    def test_mnemonic_and_passphrase_are_not_normalized(self):
        # BIP39 hashes the mnemonic and "mnemonic" + passphrase in UTF-8
        # NFKD; embit hashes them as given (MicroPython has no unicodedata),
        # so the composed and decomposed forms of one string give two seeds.
        # Normalizing would change existing seeds: this pins the current
        # behavior until that is decided.
        composed = "ni\u00f1o caf\u00e9"
        decomposed = "nin\u0303o cafe\u0301"  # its NFKD form
        mnemonic = "abandon " * 11 + "about"
        self.assertNotEqual(
            mnemonic_to_seed(mnemonic, password=composed),
            mnemonic_to_seed(mnemonic, password=decomposed),
        )
        # a mnemonic that isn't checked against a wordlist
        self.assertNotEqual(
            mnemonic_to_seed(composed, wordlist=None),
            mnemonic_to_seed(decomposed, wordlist=None),
        )
        try:
            from unicodedata import normalize
        except ImportError:  # MicroPython
            return
        self.assertEqual(normalize("NFKD", composed), decomposed)
