import sys

sys.path.insert(0, "tests")
import unittest  # stdlib before tests/unittest.py
from binascii import unhexlify
from tests.test_vectors_transaction import load_json, spends
from embit import ec
from embit.transaction import Transaction
from embit.util import secp256k1

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def der_rs(der):
    assert der[0] == 0x30
    rl = der[3]
    r = int.from_bytes(der[4 : 4 + rl], "big")
    sl = der[5 + rl]
    s = int.from_bytes(der[6 + rl : 6 + rl + sl], "big")
    return r, s


for case in load_json("bitcoin-core", "tx_valid.json"):
    if len(case) != 3 or not isinstance(case[0], list):
        continue
    tx = Transaction.parse(unhexlify(case[1]))
    for i, sighash, sig, pub, legacy in spends(case[0], tx):
        der = sig[:-1]
        try:
            s = ec.Signature.parse(der)
            parsed = "parsed"
        except Exception as e:
            parsed = "parse-error %s" % type(e).__name__
        try:
            r, sv = der_rs(der)
            high = sv > N // 2
        except Exception:
            r = sv = None
            high = "?"
        if parsed != "parsed" or high is True:
            print(
                tx.txid().hex()[:16],
                i,
                parsed,
                (
                    "high-S"
                    if high is True
                    else "low-S" if high is False else "unparsable"
                ),
                "len",
                len(der),
            )
