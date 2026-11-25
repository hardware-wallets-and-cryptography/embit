"""BIP341 wallet test vectors, see data/vectors/README.md. CPython only."""

import json
import os
from binascii import unhexlify
from io import BytesIO
from unittest import TestCase

from embit import ec
from embit.psbt import PSBT
from embit.psbtview import PSBTView
from embit.script import Script
from embit.transaction import Transaction, TransactionOutput

VECTORS = os.path.join(os.path.dirname(__file__), "data", "vectors")


def load_json(*path):
    with open(os.path.join(VECTORS, *path), encoding="utf-8") as f:
        return json.load(f)


BIP341 = load_json("bitcoin-bips", "bip-0341", "wallet-test-vectors.json")


class BIP341Test(TestCase):
    def test_key_path_sighashes(self):
        """Each input's sighash, computed by Transaction and by PSBTView, and
        the vector's signature for it, for every hash type in the vectors."""
        for case in BIP341["keyPathSpending"]:
            given = case["given"]
            tx = Transaction.parse(unhexlify(given["rawUnsignedTx"]))
            utxos = [
                TransactionOutput(u["amountSats"], Script(unhexlify(u["scriptPubKey"])))
                for u in given["utxosSpent"]
            ]
            scripts = [utxo.script_pubkey for utxo in utxos]
            values = [utxo.value for utxo in utxos]
            psbt = PSBT(tx)
            for inp, utxo in zip(psbt.inputs, utxos):
                inp.witness_utxo = utxo
            view = PSBTView.view(BytesIO(psbt.serialize()))
            for spend in case["inputSpending"]:
                i = spend["given"]["txinIndex"]
                hash_type = spend["given"]["hashType"]
                expected = unhexlify(spend["intermediary"]["sigHash"])
                with self.subTest(input=i, hash_type=hash_type):
                    for sighash in (tx.sighash_taproot, view.sighash_taproot):
                        self.assertEqual(
                            sighash(i, scripts, values, sighash=hash_type), expected
                        )
                    sig = unhexlify(spend["expected"]["witness"][0])
                    output_key = ec.PublicKey.from_xonly(scripts[i].data[2:])
                    self.assertTrue(
                        output_key.schnorr_verify(ec.SchnorrSig(sig[:64]), expected)
                    )
