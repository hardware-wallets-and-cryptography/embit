from binascii import hexlify
from unittest import TestCase
from embit.descriptor import Descriptor
from embit.script import (
    Script,
    Witness,
    multisig,
    p2pkh,
    p2sh,
    p2tr,
    p2wpkh,
    p2wsh,
    script_sig_p2sh,
)
from embit.ec import PrivateKey
from embit.hashes import hash160


def pubkeys(n):
    return [PrivateKey(bytes([i + 1]) * 32).get_public_key() for i in range(n)]


class ScriptTest(TestCase):
    def test_from_addr(self):
        pk = PrivateKey(b"\x11" * 32)
        scripts = [
            p2wpkh(pk),
            p2pkh(pk),
            p2sh(p2wpkh(pk)),
            p2tr(pk),
        ]
        for sc in scripts:
            self.assertEqual(sc, Script.from_address(sc.address()))

    def test_push(self):
        pk = PrivateKey(b"\x11" * 32)
        sc = Script(b"\x00")
        sc.push(hash160(pk.sec()))
        self.assertEqual(sc, p2wpkh(pk))

    def test_scripts_without_address(self):
        """address() raises for a script of no known output type."""
        for data in (
            b"",
            b"\x6a",  # OP_RETURN
            b"\x51",  # OP_1
            b"\x00\x13" + b"\x01" * 19,  # a 19-byte program
        ):
            sc = Script(data)
            self.assertEqual(sc.script_type(), None)
            with self.assertRaises(ValueError):
                sc.address()

    def test_scripts_and_witnesses_hash_by_value(self):
        """Equal scripts and witnesses have equal hashes."""
        pk = PrivateKey(b"\x11" * 32)
        a = p2wpkh(pk)
        b = Script.parse(a.serialize())
        self.assertEqual(hash(a), hash(b))
        self.assertEqual(len(set([a, b, p2pkh(pk)])), 2)
        w = Witness([b"\x01" * 71, pk.sec()])
        self.assertEqual(hash(w), hash(Witness.parse(w.serialize())))
        self.assertEqual(len(set([w, Witness.parse(w.serialize()), Witness()])), 2)

    def test_multisig_bounds(self):
        """multisig() takes 1 <= m <= n <= 16 and builds wsh(multi())'s script."""
        for m, n in ((0, 1), (-1, 1), (17, 17), (2, 1), (1, 17)):
            with self.assertRaises(ValueError):
                multisig(m, pubkeys(n))
        for m, n in ((1, 1), (2, 3), (16, 16)):
            keys = pubkeys(n)
            desc = "wsh(multi(%d,%s))" % (
                m,
                ",".join(hexlify(k.sec()).decode() for k in keys),
            )
            self.assertEqual(
                multisig(m, keys), Descriptor.from_string(desc).witness_script()
            )

    def test_script_sig_p2sh(self):
        """A P2SH-wrapped witness program's scriptSig is a single push of it
        (BIP141), whose hash160 is the P2SH output's."""
        pk = PrivateKey(b"\x11" * 32)
        for redeem in (p2wpkh(pk), p2wsh(p2pkh(pk))):
            sig = script_sig_p2sh(redeem)
            self.assertEqual(sig.data, bytes([len(redeem.data)]) + redeem.data)
            self.assertEqual(p2sh(redeem).data[2:22], hash160(sig.data[1:]))
