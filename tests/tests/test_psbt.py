"""PSBT tests. BIP174's test vectors are read from data/vectors, see its
README.md."""

from binascii import hexlify
from embit import ec, script
from embit.bip32 import HDKey
from embit.descriptor.arguments import Key
from embit.psbt import PSBT, CompressMode, DerivationPath, PSBTError
from embit.transaction import SIGHASH, Transaction, TransactionInput, TransactionOutput
from unittest import TestCase

from .vectors import psbt_root, psbt_signers, psbts, section


def bip174(kind):
    """A list of BIP174's PSBTs: (case, PSBT, lock time). Read in the tests,
    so that MicroPython frees them after each one."""
    return psbts(section("bip-0174.mediawiki"))[kind]


def _sigs(inp):
    """The partial signatures of an input, by SEC public key."""
    sigs = {}
    for pub, sig in inp.partial_sigs.items():
        sigs[pub.sec()] = sig
    return sigs


class PSBTTest(TestCase):

    def test_every_vector_is_read(self):
        self.assertEqual(len(bip174("invalid")), 20)
        self.assertEqual(len(bip174("valid")), 10)
        self.assertEqual(len(psbt_signers(section("bip-0174.mediawiki"))), 2)

    def test_invalid_psbts(self):
        for case, raw, _ in bip174("invalid"):
            try:
                PSBT.parse(raw)
            except:
                continue  # succeed if exception was thrown
            self.fail("Invalid psbt was parsed successfully: {}".format(case))

    def test_valid_psbts(self):
        for case, raw, _ in bip174("valid"):
            psbt_act = PSBT.parse(raw)
            msg = "Valid psbt changed after being parsed & serialized: {}".format(case)
            psbt_act.verify(ignore_missing=True)
            self.assertEqual(psbt_act.serialize(), raw, msg)

    def test_sign(self):
        """Sign BIP174's PSBT with its master key, which has the keys of both
        of its signers. The first signer uses RFC6979, as embit does, so its
        signatures must match; the second one doesn't say how it makes its
        nonces, so its keys' signatures must only verify.

        The PSBT's SegWit input carries only witness_utxo, so the test opts
        out of UTXO checks to compare against the BIP's signatures.

        Breaking change: sign_with() defaults to verify_utxos=True and would
        raise Missing non_witness_utxo on this vector.
        """
        xkey = HDKey.from_string(psbt_root(section("bip-0174.mediawiki")))
        signers = psbt_signers(section("bip-0174.mediawiki"))
        (_, unsigned, first), (_, _, second) = signers
        rfc6979 = [_sigs(inp) for inp in PSBT.parse(first).inputs]
        others = [_sigs(inp) for inp in PSBT.parse(second).inputs]
        self.assertEqual([len(sigs) for sigs in rfc6979 + others], [1, 1, 1, 1])
        # check with both compressed parsing and uncompressed
        for compress in [False, True]:
            psbt = PSBT.parse(unsigned, compress=compress)
            if compress:
                self.assertTrue(len(psbt.serialize()) < len(unsigned))
            psbt.sign_with(xkey, verify_utxos=False)
            self.assertEqual(len(psbt.inputs), 2)
            for i in range(2):
                actual = _sigs(psbt.inputs[i])
                self.assertEqual(len(actual), 2)
                for sec, sig in rfc6979[i].items():
                    self.assertEqual(actual[sec], sig)
                for sec in others[i]:
                    sig = actual[sec]
                    self.assertEqual(sig[-1], SIGHASH.ALL)
                    pub = ec.PublicKey.parse(sec)
                    signature = ec.Signature.parse(sig[:-1])
                    self.assertTrue(pub.verify(signature, psbt.sighash(i)))
