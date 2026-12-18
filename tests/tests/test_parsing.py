"""Defensive checks for complete fields and nested transaction framing."""

import sys
from binascii import a2b_base64, hexlify, unhexlify
from hashlib import sha256
from io import BytesIO, StringIO
from unittest import TestCase

from embit import base58, bech32, bip39, compact
from embit.base import EmbitError
from embit.bip32 import HDKey
from embit.descriptor import Descriptor
from embit.descriptor.descriptor import MAX_P2SH_SCRIPT_SIZE, MAX_P2WSH_SCRIPT_SIZE
from embit.descriptor.errors import DescriptorError
from embit.descriptor.miniscript import MAX_MINISCRIPT_DEPTH, Miniscript, _ScriptSize
from embit.descriptor.taptree import MAX_TAPSCRIPT_SIZE, MAX_TAPTREE_DEPTH
from embit.psbt import CompressMode, InputScope, OutputScope, PSBT, PSBTError
from embit.psbtview import GlobalTransactionView, PSBTView
from embit.liquid.pset import LInputScope, LOutputScope, PSET
from embit.liquid.psetview import GlobalLTransactionView, PSETView
from embit.liquid.transaction import (
    LTransaction,
    LTransactionInput,
    LTransactionOutput,
    Proof,
    RangeProof,
    TxInWitness,
    TxOutWitness,
)
from embit.script import Script, Witness, address_to_scriptpubkey
from embit.transaction import (
    Transaction,
    TransactionError,
    TransactionInput,
    TransactionOutput,
)
from .test_psbtview import PSBTS
from .test_psbt_versions import key_value

# MicroPython's unix port has a 2 MB heap and an 80 KB stack
MICROPYTHON = sys.implementation.name == "micropython"

try:
    from time import perf_counter as clock
except ImportError:  # MicroPython

    def clock():
        from time import ticks_ms

        return ticks_ms() / 1000


try:
    import tracemalloc
except ImportError:  # MicroPython
    tracemalloc = None


# x coordinate of the generator, a valid x-only public key
XONLY = unhexlify("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


class SequentialStream:
    """Read-only stream, optionally returning a short result at a field offset."""

    def __init__(self, data, short_at=None):
        self.source = BytesIO(data)
        self.length = len(data)
        self.short_at = short_at
        self.max_read = 0
        self.bytes_read = 0

    def read(self, size):
        self.max_read = max(size, self.max_read)
        position = self.source.seek(0, 1)
        if position == self.short_at and size:
            size -= 1
        # MicroPython's BytesIO allocates the requested size before reading
        data = self.source.read(min(size, self.length - position))
        self.bytes_read += len(data)
        return data


class TrackingStream(SequentialStream):
    def seek(self, offset, whence=0):
        return self.source.seek(offset, whence)

    def tell(self):
        return self.source.seek(0, 1)


class ParsingTest(TestCase):
    def transaction(self, locktime=0):
        return Transaction(
            vin=[TransactionInput(bytes(range(32)), 1)],
            vout=[TransactionOutput(42, Script(b""))],
            locktime=locktime,
        )

    def global_psbt(self, raw):
        return b"psbt\xff\x01\x00" + compact.to_bytes(len(raw)) + raw + b"\x00\x00\x00"

    def test_fixed_fields(self):
        raw = self.transaction().serialize()
        # Version, input txid, output index, sequence, output value, locktime.
        for offset, width in [(0, 4), (5, 32), (37, 4), (42, 4), (47, 8), (56, 4)]:
            for reader in (
                Transaction.read_from,
                lambda s: Transaction.read_vout(s, 0),
            ):
                with self.assertRaises(TransactionError):
                    reader(SequentialStream(raw, offset))
                for count in range(width):
                    with self.assertRaises(TransactionError):
                        reader(BytesIO(raw[: offset + count]))
        for reader, raw_field in (
            (TransactionInput.read_from, self.transaction().vin[0].serialize()),
            (TransactionOutput.read_from, self.transaction().vout[0].serialize()),
        ):
            with self.assertRaises(TransactionError):
                reader(SequentialStream(raw_field, 0))

    def test_locktime_and_stream_consumption(self):
        for locktime in (0, 1, 255, 256, 0xFFFFFFFF):
            tx = self.transaction(locktime)
            raw = tx.serialize()
            self.assertEqual(Transaction.parse(raw).serialize(), raw)
            expected_hash = sha256(sha256(raw).digest()).digest()
            self.assertEqual(tx.hash(), expected_hash)
            for reader in (
                Transaction.read_from,
                lambda s: Transaction.read_vout(s, 0),
            ):
                stream = BytesIO(raw + b"next")
                reader(stream)
                self.assertEqual(stream.read(), b"next")
                for missing in (1, 2, 3, 4):
                    with self.assertRaises(TransactionError):
                        reader(BytesIO(raw[:-missing]))
            with self.assertRaises(EmbitError):
                Transaction.parse(raw + b"next")
            output, txhash = Transaction.read_vout(BytesIO(raw), 0)
            self.assertEqual(output.serialize(), tx.vout[0].serialize())
            self.assertEqual(txhash, expected_hash)

    def test_compact(self):
        with self.assertRaises(ValueError):
            compact.read_from(BytesIO(b""))
        for prefix, width, smallest in (
            (253, 2, 253),
            (254, 4, 1 << 16),
            (255, 8, 1 << 32),
        ):
            raw = bytes([prefix]) + smallest.to_bytes(width, "little")
            self.assertEqual(compact.to_bytes(compact.from_bytes(raw)), raw)
            for count in range(1, len(raw)):
                with self.assertRaises(ValueError):
                    compact.from_bytes(raw[:count])
            with self.assertRaises(ValueError):
                compact.read_from(SequentialStream(raw, 1))
            # Bitcoin Core rejects values that fit a shorter encoding
            for value in (0, 1, smallest - 1):
                with self.assertRaises(ValueError):
                    compact.from_bytes(
                        bytes([prefix]) + value.to_bytes(width, "little")
                    )
        for value in (0, 252, 253, 65535, 65536, 0xFFFFFFFF, 0x100000000, 2**64 - 1):
            self.assertEqual(compact.from_bytes(compact.to_bytes(value)), value)

    def test_compact_range_and_stream_type(self):
        # a CompactSize holds 0 to 2**64 - 1: to_bytes() refuses the rest
        self.assertEqual(compact.to_bytes(2**64 - 1), b"\xff" * 9)
        for value in (-1, -(2**64), 2**64, 2**100):
            with self.assertRaises(ValueError):
                compact.to_bytes(value)
        # a text stream is the caller's mistake, not malformed input
        with self.assertRaises(TypeError):
            compact.read_from(StringIO("a"))

    def test_lengths_are_bounded_by_max_size(self):
        # A length or count above MAX_SIZE is rejected before it is used to
        # read, seek or allocate. It used to raise OverflowError or request
        # the whole length from the stream.
        tx = self.transaction().serialize()
        for size in (compact.MAX_SIZE + 1, 2**32, 2**64 - 1):
            big = compact.to_bytes(size)
            for reader, raw in (
                (Script.read_from, big),
                (Witness.read_from, big),
                (Witness.read_from, b"\x01" + big),
                (TransactionInput.read_from, bytes(36) + big),
                (TransactionOutput.read_from, bytes(8) + big),
                (Transaction.read_from, tx[:4] + big),
                (Transaction.read_from, tx[:4] + b"\x00\x01" + big),
                (Transaction.read_from, tx[:46] + big),
                (lambda s: Transaction.read_vout(s, 0), tx[:4] + big),
                (lambda s: Transaction.read_vout(s, 0), tx[:46] + big),
                (lambda s: GlobalTransactionView(s, 0).num_vin, tx[:4] + big),
                (lambda s: GlobalTransactionView(s, 0).vout(0), tx[:46] + big),
                (lambda s: GlobalTransactionView(s, 0).locktime, tx[:55] + big),
                (PSBT.read_from, b"psbt\xff" + big),
                (PSBT.read_from, b"psbt\xff\x01\x00" + big),
                (lambda s: InputScope().read_value(s, b"\x00"), big),
                (PSBTView.view, b"psbt\xff" + big),
                (PSBTView.view, b"psbt\xff\x01\x00" + big),
                (PSBTView.view, b"psbt\xff\x01\x02" + big),
                (PSBTView.view, b"psbt\xff\x01\x70" + big),
                (LTransaction.read_from, bytes(5) + big),
                (Proof.read_from, big),
                (PSETView.view, b"pset\xff" + big),
            ):
                stream = TrackingStream(raw)
                with self.assertRaises((EmbitError, ValueError)):
                    reader(stream)
                self.assertTrue(stream.max_read <= compact.MAX_SIZE)
        # MAX_SIZE itself is allowed and fails only because the data is short
        stream = TrackingStream(compact.to_bytes(compact.MAX_SIZE) + b"abc")
        with self.assertRaises(ValueError):
            Script.read_from(stream)
        self.assertEqual(stream.max_read, compact.MAX_SIZE)

    def test_v2_counts_are_not_trusted(self):
        # PSBT.parse() created a scope for every declared PSBTv2 input and
        # output before reading any (about 1.5 KB each), and PSBTView fee()
        # and verify() a byte per declared input: 2**40 inputs exhausted
        # memory and 2**63 raised OverflowError.
        def v2(magic, num_inputs):
            fields = (
                (b"\x02", (2).to_bytes(4, "little")),
                (b"\x04", compact.to_bytes(num_inputs)),
                (b"\x05", compact.to_bytes(0)),
                (b"\xfb", (2).to_bytes(4, "little")),
            )
            # a single input scope follows, whatever the count
            scope = key_value(b"\x0e", bytes(32)) + key_value(b"\x0f", bytes(4))
            return (
                magic
                + b"".join(key_value(*f) for f in fields)
                + b"\x00"
                + scope
                + b"\x00"
            )

        created = []

        class CountedScope(InputScope):
            def __init__(self, *args, **kwargs):
                created.append(1)
                super().__init__(*args, **kwargs)

        class CountedPSBT(PSBT):
            PSBTIN_CLS = CountedScope

        with self.assertRaises((EmbitError, ValueError)):
            CountedPSBT.parse(v2(PSBT.MAGIC, 1000))
        # one per scope read, not one per declared input
        self.assertTrue(len(created) < 5)
        for magic, view, methods in (
            (PSBT.MAGIC, PSBTView.view, ("fee", "verify")),
            (PSET.MAGIC, PSETView.view, ("verify",)),
        ):
            for name in methods:
                method = getattr(view(BytesIO(v2(magic, compact.MAX_SIZE))), name)
                if tracemalloc:
                    tracemalloc.start()
                with self.assertRaises((EmbitError, ValueError)):
                    method()
                if tracemalloc:
                    peak = tracemalloc.get_traced_memory()[1]
                    tracemalloc.stop()
                    self.assertTrue(peak < 2**20)
        for magic, parse, view in (
            (PSBT.MAGIC, PSBT.parse, PSBTView.view),
            (PSET.MAGIC, PSET.parse, PSETView.view),
        ):
            with self.assertRaises((EmbitError, ValueError)):
                parse(v2(magic, compact.MAX_SIZE))
            for count in (compact.MAX_SIZE + 1, 2**63, 2**64 - 1):
                with self.assertRaises(PSBTError):
                    parse(v2(magic, count))
                with self.assertRaises(PSBTError):
                    view(BytesIO(v2(magic, count)))

    def test_taproot_leaf_hash_count_is_bounded(self):
        # The leaf hash count of a Taproot derivation drove a loop of empty
        # reads: 2**64 - 1 never finished and MAX_SIZE took seconds.
        origin = b"\x01\x02\x03\x04" + bytes(4)
        for cls, key in ((InputScope, b"\x16"), (OutputScope, b"\x07")):
            for count in (2, compact.MAX_SIZE, compact.MAX_SIZE + 1, 2**64 - 1):
                value = compact.to_bytes(count) + bytes(32) + origin
                stream = BytesIO(compact.to_bytes(len(value)) + value)
                start = clock()
                with self.assertRaises((EmbitError, ValueError)):
                    cls().read_value(stream, key + XONLY)
                self.assertTrue(clock() - start < 1)
            value = compact.to_bytes(1) + bytes(32) + origin
            scope = cls()
            scope.read_value(BytesIO(compact.to_bytes(len(value)) + value), key + XONLY)
            ((leaves, der),) = scope.taproot_bip32_derivations.values()
            self.assertEqual(leaves, [bytes(32)])
            self.assertEqual((der.fingerprint, der.derivation), (origin[:4], [0]))

    def test_psbt_keys_are_unique(self):
        # BIP174: a PSBT with a duplicate key is invalid, and Bitcoin Core
        # rejects it. These fields kept the first or the last value; a
        # compressed input kept the last previous transaction.
        derivation = b"\x00\x01\x02\x03\x04" + bytes(4)
        prev = self.transaction()
        compressed = {
            "vin": TransactionInput(prev.txid(), 0),
            "compress": CompressMode.CLEAR_ALL,
        }
        for cls, key, value, kwargs in (
            (InputScope, b"\x16" + XONLY, derivation, {}),
            (InputScope, b"\x17", XONLY, {}),
            (InputScope, b"\x18", bytes(32), {}),
            (OutputScope, b"\x05", XONLY, {}),
            (OutputScope, b"\x07" + XONLY, derivation, {}),
            (InputScope, b"\x00", prev.serialize(), compressed),
        ):
            field = key_value(key, value)
            cls.read_from(BytesIO(field + b"\x00"), **kwargs)
            with self.assertRaises(PSBTError):
                cls.read_from(BytesIO(field + field + b"\x00"), **kwargs)

    def test_every_psbt_field_is_unique(self):
        # BIP174: duplicate keys make a PSBT invalid. The fields with their
        # own duplicate checks, which no test reached
        pub = b"\x02" + XONLY
        der_sig = b"\x30\x06\x02\x01\x01\x02\x01\x01\x01"  # r = s = 1, ALL
        derivation = b"\x00\x01\x02\x03" + bytes(4)
        for cls, key, value in (
            (InputScope, b"\x02" + pub, der_sig),  # partial signature
            (InputScope, b"\x05", b"\x51"),  # witness script
            (InputScope, b"\x07", b"\x51"),  # final scriptSig
            (InputScope, b"\x08", b"\x01\x01\x51"),  # final script witness
            (InputScope, b"\x13", bytes(64)),  # taproot key signature
            (InputScope, b"\x14" + XONLY + bytes(32), bytes(64)),  # script sig
            (InputScope, b"\x15\xc0" + XONLY, b"\x51\xc0"),  # leaf script
            (OutputScope, b"\x01", b"\x51"),  # witness script
            (OutputScope, b"\x02" + pub, derivation),  # BIP32 derivation
        ):
            field = key_value(key, value)
            cls.read_from(BytesIO(field + b"\x00"))
            with self.assertRaises(PSBTError):
                cls.read_from(BytesIO(field + field + b"\x00"))

    def test_psbt_derivations_have_fingerprints(self):
        # BIP174 and BIP371: a derivation is a 4-byte fingerprint and 4 bytes
        # per index, as Bitcoin Core requires. Values of up to 3 bytes were
        # read as a short or empty fingerprint.
        sec = b"\x02" + XONLY
        xpub = HDKey.from_seed(bytes(32)).to_public()
        tx = key_value(b"\x00", self.transaction().serialize())
        for size in range(10):
            value = bytes(range(1, size + 1))
            valid = size >= 4 and size % 4 == 0
            for cls, key, data in (
                (InputScope, b"\x06" + sec, value),
                (OutputScope, b"\x02" + sec, value),
                (InputScope, b"\x16" + XONLY, b"\x00" + value),
                (OutputScope, b"\x07" + XONLY, b"\x00" + value),
            ):
                stream = BytesIO(key_value(key, data) + b"\x00")
                if valid:
                    cls.read_from(stream)
                    continue
                with self.assertRaises(PSBTError):
                    cls.read_from(stream)
            raw = b"psbt\xff" + tx + key_value(b"\x01" + xpub.serialize(), value)
            raw += b"\x00" * 3
            if valid:
                self.assertEqual(PSBT.parse(raw).xpubs[xpub].fingerprint, value[:4])
                continue
            with self.assertRaises(PSBTError):
                PSBT.parse(raw)

    def test_psbt_partial_signatures_are_der(self):
        # BIP174: a partial signature is a DER signature and its sighash type,
        # and Bitcoin Core accepts only BIP66 strict DER with a defined type.
        # Any value was accepted.
        key = b"\x02\x02" + XONLY
        r = b"\x02\x01\x01"
        der = b"\x30\x06" + r + r
        # high S values parse, as in Core: only verification needs low S
        high_s = b"\x30\x26" + r + b"\x02\x21\x00\x80" + bytes(31)
        for sig in (der + b"\x01", der + b"\x83", high_s + b"\x01"):
            scope = InputScope.read_from(BytesIO(key_value(key, sig) + b"\x00"))
            self.assertEqual(list(scope.partial_sigs.values()), [sig])
        for sig in (
            b"",
            b"\x01",
            der,
            der + b"\x00",
            der + b"\x04",
            der + b"\x84",
            b"\x30\x07\x02\x02\x00\x01" + r + b"\x01",
            b"\x30\x06\x02\x01\x80" + r + b"\x01",
            der + b"\x01\x01",
            b"\x31" + der[1:] + b"\x01",
        ):
            with self.assertRaises(PSBTError):
                InputScope.read_from(BytesIO(key_value(key, sig) + b"\x00"))

    def test_spent_output_index_is_checked(self):
        # Bitcoin Core checks an input's output index against its
        # non_witness_utxo before using it (PSBTInput::GetUTXO()). PSBT.parse()
        # keeps the whole previous transaction, and these accessors indexed it
        # directly: an index past its outputs raised IndexError.
        prev = self.transaction()
        root = HDKey.from_seed(bytes(32))
        for vout, valid in ((0, True), (1, False), (0xFFFFFFFF, False)):
            tx = Transaction(
                vin=[TransactionInput(prev.txid(), vout)],
                vout=[TransactionOutput(40, Script(b""))],
            )
            psbt = PSBT(tx)
            psbt.inputs[0].non_witness_utxo = prev
            for version in (0, 2):
                psbt.version = version
                parsed = PSBT.parse(psbt.serialize())
                inp = parsed.inputs[0]
                for access in (
                    lambda: inp.utxo,
                    lambda: inp.script_pubkey,
                    lambda: inp.is_taproot,
                    lambda: parsed.utxo(0),
                    lambda: parsed.fee(verify_utxos=False),
                    lambda: parsed.sign_with(root, verify_utxos=False),
                    lambda: parsed.fee(),
                    lambda: parsed.sign_with(root),
                ):
                    if valid:
                        access()
                        continue
                    with self.assertRaises(PSBTError):
                        access()

    def test_miniscript_nesting_is_bounded(self):
        # Every level recursed while parsing, verifying and compiling: depth
        # 1000 raised RecursionError, and far less overflows MicroPython.
        key = "02" + hexlify(XONLY).decode()
        deep = 1000 if MICROPYTHON else 10000
        for desc in (
            "wsh(" + "and_v(v:pk(%s)," % key * deep + "pk(%s)" % key + ")" * deep + ")",
            "wsh(" + "c" * deep + ":pk_k(%s))" % key,
            "wsh(" + "or_i(0," * deep + "pk(%s)" % key + ")" * deep + ")",
        ):
            start = clock()
            with self.assertRaises(DescriptorError):
                Descriptor.from_string(desc)
            self.assertTrue(clock() - start < 1)
        # and_v(v:older(1), ...) adds one level, its v:older(1) argument two
        for levels in (MAX_MINISCRIPT_DEPTH - 2, MAX_MINISCRIPT_DEPTH - 1):
            ms = "and_v(v:older(1)," * levels + "older(1)" + ")" * levels
            if levels + 2 > MAX_MINISCRIPT_DEPTH:
                with self.assertRaises(DescriptorError):
                    Descriptor.from_string("wsh(%s)" % ms)
                continue
            desc = Descriptor.from_string("wsh(%s)" % ms)
            self.assertEqual(str(desc), "wsh(%s)" % ms)
            self.assertEqual(len(desc.miniscript), len(desc.miniscript.compile()))
            self.assertEqual(desc.keys, [])
            desc.script_pubkey()

    def test_taptree_depth_is_bounded(self):
        # BIP341 allows leaves 128 levels deep. Deeper trees parsed, and
        # 10000 levels raised RecursionError.
        leaf = "pk(%s)" % hexlify(XONLY).decode()
        depths = (MAX_TAPTREE_DEPTH, MAX_TAPTREE_DEPTH + 1, 10000)
        if MICROPYTHON:
            # its stack holds about 50 levels (16 with a 32 KB stack), and
            # 10000 levels don't fit its heap
            depths = (16, MAX_TAPTREE_DEPTH + 1, 1000)
        for depth in depths:
            tree = ("{%s," % leaf) * depth + leaf + "}" * depth
            desc = "tr(%s,%s)" % (hexlify(XONLY).decode(), tree)
            if depth <= MAX_TAPTREE_DEPTH:
                parsed = Descriptor.from_string(desc)
                self.assertEqual(str(parsed), desc)
                self.assertEqual(len(parsed.taptree.tweak()), 32)
                continue
            start = clock()
            with self.assertRaises(DescriptorError):
                Descriptor.from_string(desc)
            self.assertTrue(clock() - start < 1)

    def test_script_size_is_bounded_while_parsing(self):
        # Miniscript was parsed to the end before its size was checked, so 1 MB
        # of keys in wsh() took 2.3 s, and Taproot leaves had no limit at all.
        # Bitcoin Core's miniscript Parse() stops once the script is larger
        # than MaxScriptSize().
        xonly = hexlify(XONLY).decode()

        def miniscript(size, key):
            # v:older(n) is n's push, CHECKSEQUENCEVERIFY and an OP_VERIFY that
            # isn't counted while parsing; thresh(1,pk(key)) is the key's push,
            # CHECKSIG, 1 and EQUAL; each a:0 adds 4 bytes
            for n in (1, 17, 128, 32768):
                push = 1 + (n > 16) + (n > 127) + (n > 32767)
                rest = size - (push + 2) - (len(key) // 2 + 4)
                if rest % 4 == 0:
                    subs = ",a:0" * (rest // 4)
                    return "and_v(v:older(%d),thresh(1,pk(%s)%s))" % (n, key, subs)

        cases = [("sh(%s)", "02" + xonly, MAX_P2SH_SCRIPT_SIZE)]
        # scripts at these limits are 900 to 82,000 fragments, more than
        # MicroPython's heap holds once the tests are loaded
        if not MICROPYTHON:
            cases.append(("wsh(%s)", "02" + xonly, MAX_P2WSH_SCRIPT_SIZE))
            cases.append(("sh(wsh(%s))", "02" + xonly, MAX_P2WSH_SCRIPT_SIZE))
            cases.append(("tr(" + xonly + ",%s)", xonly, MAX_TAPSCRIPT_SIZE))
        for template, key, limit in cases:
            desc = Descriptor.from_string(template % miniscript(limit, key))
            ms = desc.taptree.tree.miniscript if desc.taproot else desc.miniscript
            self.assertEqual(len(ms.compile()), limit)
            for size in (limit + 1, 4 * limit):
                stream = BytesIO((template % miniscript(size, key)).encode())
                with self.assertRaises(DescriptorError):
                    Descriptor.read_from(stream)
                # each a:0 is 4 characters, so parsing stopped near the limit
                self.assertTrue(stream.seek(0, 1) < 2 * limit)
        # the running size of each fragment and wrapper is its compiled size
        k, h32, h20 = "02" + xonly, "ab" * 32, "cd" * 20
        for taproot, items in (
            (
                False,
                ["0", "1", "pk_k(%s)" % k, "pk_h(%s)" % k, "pk(%s)" % k, "pkh(%s)" % k]
                + ["older(17)", "after(500000)", "sha256(%s)" % h32]
                + ["hash256(%s)" % h32, "ripemd160(%s)" % h20, "hash160(%s)" % h20]
                + ["andor(0,1,0)", "and_v(1,0)", "and_b(0,1)", "and_n(0,1)"]
                + ["or_b(0,1)", "or_c(0,1)", "or_d(0,1)", "or_i(0,1)"]
                + ["thresh(2,0,1,0)", "multi(1,%s,%s)" % (k, k)]
                + ["sortedmulti(1,%s)" % k, "asctdjnlu:0", "v:pk(%s)" % k],
            ),
            (
                True,
                ["pk(%s)" % xonly, "multi_a(1,%s,%s)" % (xonly, xonly)]
                + ["sortedmulti_a(1,%s)" % xonly],
            ),
        ):
            for item in items:
                size = _ScriptSize()
                ms = Miniscript.read_from(BytesIO(item.encode()), taproot, size=size)
                self.assertEqual(size.size, len(ms.compile()))
        # v: appends OP_VERIFY after CHECKSEQUENCEVERIFY, checked once compiled
        size = _ScriptSize()
        ms = Miniscript.read_from(BytesIO(b"v:older(1)"), size=size)
        self.assertEqual(size.size, len(ms.compile()) - 1)

    def test_liquid_transaction_fields_are_complete(self):
        # Short reads of fixed fields and proofs were accepted: a truncated
        # transaction parsed with a shorter locktime, proof or asset.
        tx = LTransaction(
            vin=[LTransactionInput(bytes(range(32)), 1, Script(b""))],
            vout=[
                LTransactionOutput(bytes([1]) + bytes(range(32)), 42, Script(b"\x51")),
                LTransactionOutput(
                    b"\x0a" + bytes(32),
                    b"\x08" + bytes(32),
                    Script(b""),
                    ecdh_pubkey=b"\x02" + bytes(32),
                ),
            ],
        )
        tx.vout[1].witness = TxOutWitness(Proof(b"\x01\x02"), RangeProof(bytes(10)))
        raw = tx.serialize()
        self.assertEqual(LTransaction.parse(raw).serialize(), raw)
        for n in range(len(raw)):
            with self.assertRaises((EmbitError, ValueError)):
                LTransaction.parse(raw[:n])
            with self.assertRaises((EmbitError, ValueError)):
                LTransaction.read_vout(BytesIO(raw[:n]), 0)
        # the witness flag is 0 or 1
        for flag in (b"\x02", b"\xff"):
            with self.assertRaises(TransactionError):
                LTransaction.parse(raw[:4] + flag + raw[5:])

    def test_pset_integer_fields_have_fixed_sizes(self):
        # Integers of any length were accepted; longer than their field they
        # failed to serialize with OverflowError.
        for cls, key, size in (
            (LInputScope, b"\xfc\x08elements\x00", 8),
            (LInputScope, b"\xfc\x04pset\x00", 8),
            (LInputScope, b"\xfc\x04pset\x0a", 8),
            (LOutputScope, b"\xfc\x04pset\x08", 4),
        ):
            for length in (0, size - 1, size + 1):
                stream = BytesIO(compact.to_bytes(length) + b"\xff" * length)
                with self.assertRaises(PSBTError):
                    cls().read_value(stream, key)
            value = compact.to_bytes(size) + b"\x07" * size
            scope = cls()
            scope.read_value(BytesIO(value), key)
            self.assertTrue(
                compact.to_bytes(len(key)) + key + value in scope.serialize()
            )

    def test_megabyte_strings_are_bounded(self):
        # Base58 decoding and number parsing were quadratic: a 1 MB address
        # took minutes, a 1 MB timelock in a descriptor 99 s.
        # A megabyte string doesn't fit MicroPython's heap; at 50 KB the
        # quadratic parsers took 1.8 to 6.5 s there.
        length = 50000 if MICROPYTHON else 1000000
        for parse, prefix, filler, suffix in (
            (base58.decode, "", "z", ""),
            (base58.decode_check, "", "2", ""),
            (address_to_scriptpubkey, "bc1", "q", ""),
            (address_to_scriptpubkey, "1", "z", ""),
            (lambda s: bech32.decode("bc", s), "bc1", "q", ""),
            (bip39.mnemonic_to_bytes, "", "abandon ", ""),
            (Descriptor.from_string, "wsh(", "a", ""),
            (Descriptor.from_string, "wpkh(", "z", ")"),
            (Descriptor.from_string, "wsh(older(", "9", "))"),
            (Descriptor.from_string, "wsh(older(", "0", "1))"),
            (Descriptor.from_string, "wsh(", "v", ":older(1))"),
        ):
            # one string at a time, as MicroPython's heap can't hold them all
            s = prefix + filler * (length // len(filler)) + suffix
            start = clock()
            try:
                parse(s)
            except (EmbitError, ValueError):
                pass
            self.assertTrue(clock() - start < 1)
        # the limit is far above the longest standard object, an xpub
        s = "z" * base58.MAX_DECODE_LENGTH
        self.assertEqual(base58.encode(base58.decode(s)), s)
        with self.assertRaises(ValueError):
            base58.decode(s + "z")

    def test_witness(self):
        for items in ([], [b""], [b"", b"abc", b""]):
            raw = Witness(items).serialize()
            self.assertEqual(Witness.parse(raw).items, items)
        with self.assertRaises(ValueError):
            Witness.parse(b"\x02\x00\x03ab")
        with self.assertRaises(ValueError):
            Witness.read_from(SequentialStream(b"\x01\x03abc", 2))
        tx = self.transaction()
        tx.vin[0].witness = Witness([b"abc"])
        raw = tx.serialize()
        self.assertEqual(Transaction.parse(raw).serialize(), raw)
        for reader in (Transaction.read_from, lambda s: Transaction.read_vout(s, 0)):
            with self.assertRaises(ValueError):
                reader(BytesIO(raw[:-5]))
        self.assertEqual(Transaction.read_vout(BytesIO(raw), 0)[1], tx.hash())

    def test_witness_flag_needs_a_witness(self):
        # Bitcoin Core and Elements reject a witness serialization in which
        # every witness is empty: "Superfluous witness record". It parsed, and
        # serialized as other bytes, without the marker or flag.
        tx = self.transaction()
        tx.vin.append(TransactionInput(bytes(range(32)), 2))
        legacy = tx.serialize()
        segwit = legacy[:4] + b"\x00\x01" + legacy[4:-4] + b"\x00\x00" + legacy[-4:]
        no_inputs = legacy[:4] + b"\x00\x01\x00\x00" + legacy[-4:]
        for raw in (segwit, no_inputs):
            with self.assertRaises(TransactionError):
                Transaction.parse(raw)
        with self.assertRaises(TransactionError):
            Transaction.read_vout(BytesIO(segwit), 0)
        # one witness stack, even of an empty item, is enough
        tx.vin[1].witness = Witness([b""])
        raw = tx.serialize()
        self.assertEqual(Transaction.parse(raw).serialize(), raw)
        self.assertEqual(Transaction.read_vout(BytesIO(raw), 0)[1], tx.hash())
        ltx = LTransaction(
            vin=[LTransactionInput(bytes(range(32)), 1, Script(b""))],
            vout=[
                LTransactionOutput(bytes([1]) + bytes(range(32)), 42, Script(b"\x51"))
            ],
        )
        raw = ltx.serialize()
        witnesses = TxInWitness().serialize() + TxOutWitness().serialize()
        flagged = raw[:4] + b"\x01" + raw[5:] + witnesses
        with self.assertRaises(TransactionError):
            LTransaction.parse(flagged)
        with self.assertRaises(TransactionError):
            LTransaction.read_vout(BytesIO(flagged), 0)

    def test_existing_fixture(self):
        psbt = PSBT.from_string(PSBTS[0])
        raw = psbt.tx.serialize()
        self.assertEqual(Transaction.parse(raw).serialize(), raw)
        view = PSBTView.view(BytesIO(a2b_base64(PSBTS[0])))
        for i, output in enumerate(psbt.tx.vout):
            parsed, txhash = Transaction.read_vout(BytesIO(raw), i)
            self.assertEqual(parsed.serialize(), output.serialize())
            self.assertEqual(txhash, sha256(sha256(raw).digest()).digest())
            self.assertEqual(view.tx.vout(i).serialize(), output.serialize())

    def test_non_witness_boundary(self):
        tx = self.transaction()
        raw = tx.serialize()
        following = b"\x01\x03\x04\x01\x00\x00\x00\x00"
        for mode in (
            CompressMode.KEEP_ALL,
            CompressMode.CLEAR_ALL,
            CompressMode.PARTIAL,
        ):
            vin = TransactionInput(tx.txid(), 0)
            scope = InputScope(vin=vin, compress=mode)
            stream = SequentialStream(compact.to_bytes(len(raw)) + raw + following)
            scope.read_value(stream, b"\x00")
            self.assertEqual(stream.read(len(following)), following)
            if mode:
                self.assertEqual(scope._utxo.serialize(), tx.vout[0].serialize())
                self.assertEqual(scope._txhash, tx.hash())
            else:
                self.assertEqual(scope.non_witness_utxo.serialize(), raw)
            for value, length in (
                (raw, len(raw) - 1),
                (raw + b"x", len(raw) + 1),
                (raw[:-1], len(raw)),
            ):
                scope = InputScope(vin=vin, compress=mode)
                stream = SequentialStream(compact.to_bytes(length) + value)
                with self.assertRaises(PSBTError):
                    scope.read_value(stream, b"\x00")
                self.assertEqual(scope.non_witness_utxo, None)
                self.assertEqual(scope._utxo, None)
                self.assertEqual(scope._txhash, None)
            scope = InputScope(vin=vin, compress=mode)
            stream = SequentialStream(compact.to_bytes(len(raw) - 1) + raw + following)
            with self.assertRaises(PSBTError):
                scope.read_value(stream, b"\x00")
            self.assertTrue(
                stream.source.seek(0, 1)
                <= len(compact.to_bytes(len(raw))) + len(raw) - 1
            )

    def test_global_boundaries(self):
        raw = self.transaction().serialize()
        for value in (raw[:-1], raw[:-4], raw + b"x"):
            payload = self.global_psbt(value)
            with self.assertRaises(EmbitError):
                PSBT.parse(payload)
            with self.assertRaises(PSBTError):
                PSBTView.view(BytesIO(payload))
        with self.assertRaises(PSBTError):
            PSBT.parse(self.global_psbt(raw)[:20])
        with self.assertRaises(PSBTError):
            PSBTView.view(BytesIO(self.global_psbt(raw)[:20]))
        prefix = b"prefix"
        stream = BytesIO(prefix + self.global_psbt(raw))
        stream.seek(len(prefix))
        view = PSBTView.view(stream, offset=len(prefix))
        self.assertEqual(view.tx.version, 2)
        self.assertEqual(view.tx.locktime, 0)
        self.assertEqual(
            view.tx.vin(0).serialize(), self.transaction().vin[0].serialize()
        )
        self.assertEqual(view.tx.vout(0).value, 42)
        view.seek_to_scope(2)
        self.assertEqual(stream.read(), b"")

    def test_direct_views(self):
        raw = self.transaction().serialize()
        for length in (None, len(raw)):
            view = GlobalTransactionView(BytesIO(raw), 0, length)
            self.assertEqual(view.locktime, 0)
            self.assertEqual(view.version, 2)
            self.assertEqual(view.vout(0).value, 42)
        with self.assertRaises(TransactionError):
            _ = GlobalTransactionView(BytesIO(b"\x02"), 0).version
        with self.assertRaises(TransactionError):
            _ = GlobalTransactionView(BytesIO(raw[:-1]), 0).locktime
        for offset, width in ((0, 4), (5, 32), (37, 4), (42, 4), (47, 8), (56, 4)):
            view = GlobalTransactionView(BytesIO(raw), 0, offset + width - 1)
            with self.assertRaises(PSBTError):
                if offset == 0:
                    _ = view.version
                elif offset < 47:
                    view.vin(0)
                elif offset == 47:
                    view.vout(0)
                else:
                    _ = view.locktime
        # Truncated CompactSize count cannot read into a following map.
        with self.assertRaises(PSBTError):
            _ = GlobalTransactionView(BytesIO(raw[:4] + b"\xfd\x01\x00"), 0, 6).num_vin

    def test_view_skips_are_checked_and_chunked(self):
        tx = self.transaction()
        tx.vout.insert(0, TransactionOutput(5, Script(bytes(4096))))
        raw = tx.serialize()
        stream = TrackingStream(raw)
        view = GlobalTransactionView(stream, 0, len(raw))
        self.assertEqual(view.locktime, 0)
        self.assertEqual(view.vout(1).value, 42)
        self.assertTrue(stream.max_read <= 32)
        stream = TrackingStream(raw[:100])
        with self.assertRaises(PSBTError):
            _ = GlobalTransactionView(stream, 0, len(raw)).locktime
        # Non-canonical counts are rejected instead of being read with an
        # offset that differs from their re-encoding.
        raw = self.transaction().serialize()
        extended = raw[:4] + b"\xfd\x01\x00" + raw[5:46] + b"\xfd\x01\x00" + raw[47:]
        for access in (lambda v: v.locktime, lambda v: v.vout(0)):
            with self.assertRaises(ValueError):
                access(GlobalTransactionView(BytesIO(extended), 0, len(extended)))
        # Canonical multi-byte counts keep their actual offsets.
        tx = self.transaction()
        tx.vout = [TransactionOutput(i, Script(b"")) for i in range(253)]
        raw = tx.serialize()
        view = GlobalTransactionView(BytesIO(raw), 0, len(raw))
        self.assertEqual(view.locktime, 0)
        self.assertEqual(view.vout(252).value, 252)

    def test_scope_reads_do_not_rescan_inputs(self):
        tx = self.transaction()
        tx.vin = [TransactionInput(bytes(range(32)), i) for i in range(32)]
        stream = TrackingStream(PSBT(tx).serialize())
        view = PSBTView.view(stream)
        stream.bytes_read = 0
        for i in range(len(tx.vin)):
            self.assertEqual(view.input(i).vin.serialize(), tx.vin[i].serialize())
        self.assertTrue(stream.bytes_read < 2 * len(tx.serialize()))

    def test_view_reuses_checked_script_ranges(self):
        tx = self.transaction()
        tx.vout.insert(0, TransactionOutput(5, Script(bytes(4096))))
        raw = tx.serialize()
        prefix = b"prefix"
        for length in (None, len(raw)):
            stream = TrackingStream(prefix + raw + b"following")
            view = GlobalTransactionView(stream, len(prefix), length)
            self.assertEqual(view.locktime, 0)
            stream.bytes_read = 0
            for _ in range(4):
                stream.seek(len(prefix) + len(raw) + 1)
                self.assertEqual(view.vout(1).value, 42)
            self.assertTrue(stream.bytes_read < 128)
            self.assertTrue(stream.max_read <= 32)
            # Accessed fields still require complete reads after traversal.
            stream.short_at = view.vin0_offset
            error = TransactionError if length is None else PSBTError
            with self.assertRaises(error):
                view.vin(0)

    def test_view_checks_unvisited_ranges_after_external_seek(self):
        raw = self.transaction().serialize()
        for length in (None, len(raw)):
            stream = TrackingStream(raw[:-1])
            view = GlobalTransactionView(stream, 0, length)
            stream.seek(len(raw))
            error = TransactionError if length is None else PSBTError
            with self.assertRaises(error):
                _ = view.locktime

    def test_compressed_memory_and_witness_utxo(self):
        tx = self.transaction()
        tx.vin[0].witness = Witness([b"abc", b""])
        tx.vout = [TransactionOutput(i, Script(b"")) for i in range(512)]
        raw = tx.serialize()
        scope = InputScope(
            vin=TransactionInput(tx.txid(), 511), compress=CompressMode.CLEAR_ALL
        )
        stream = SequentialStream(compact.to_bytes(len(raw)) + raw)
        scope.read_value(stream, b"\x00")
        self.assertEqual(scope._utxo.value, 511)
        self.assertEqual(scope._txhash, tx.hash())
        self.assertTrue(stream.max_read <= 32)

    def test_global_tx_scriptsig_must_be_empty(self):
        for signed in ([0], [1], [0, 1, 2]):
            tx = self.transaction(locktime=7)
            tx.vin = [TransactionInput(bytes(range(32)), i) for i in range(3)]
            for i in signed:
                tx.vin[i].script_sig = Script(b"\x51\x51")
            raw = tx.serialize()
            payload = self.global_psbt(raw)[:-1] + b"\x00" * 3
            with self.assertRaises(PSBTError):
                PSBT.parse(payload)
            with self.assertRaises(PSBTError):
                PSBTView.view(BytesIO(payload))
            for length in (None, len(raw)):
                view = GlobalTransactionView(BytesIO(raw), 0, length)
                self.assertEqual(view.num_vin, 3)
                # Validation must not depend on what is accessed first.
                for access in (
                    lambda v: v.num_vout,
                    lambda v: v.vout(0),
                    lambda v: v.locktime,
                    lambda v: v.vin(0),
                    lambda v: v.vin(1),
                    lambda v: v.vin(2),
                ):
                    view = GlobalTransactionView(BytesIO(raw), 0, length)
                    with self.assertRaises(PSBTError):
                        access(view)
        # A signed input used to shift the outpoint read for the next one.
        tx = self.transaction()
        tx.vin = [
            TransactionInput(bytes(32), 0, Script(b"\x51"), sequence=0),
            TransactionInput(bytes(32), 1, sequence=0),
        ]
        with self.assertRaises(PSBTError):
            GlobalTransactionView(BytesIO(tx.serialize()), 0).vin(1)
        # Unsigned transactions are unaffected.
        tx = self.transaction(locktime=7)
        tx.vin = [TransactionInput(bytes(range(32)), i) for i in range(3)]
        payload = PSBT(tx).serialize()
        self.assertEqual(PSBT.parse(payload).serialize(), payload)
        view = PSBTView.view(BytesIO(payload))
        self.assertEqual(view.locktime, 7)
        self.assertEqual(view.vin(2).serialize(), tx.vin[2].serialize())

    def test_scriptsig_length_bit_flips(self):
        # A flipped scriptSig length byte used to shift what the view read
        # while the fixed-stride offsets still pointed at plausible fields.
        tx = self.transaction(locktime=7)
        tx.vout = [
            TransactionOutput(i, Script(b"\x76\xa9\x14" + bytes(20) + b"\x88\xac"))
            for i in range(2)
        ]
        payload = PSBT(tx).serialize()
        offset = payload.index(tx.serialize()) + 4 + 1 + 36
        self.assertEqual(payload[offset], 0)
        for bit in range(8):
            mutant = bytearray(payload)
            mutant[offset] ^= 1 << bit
            # Large lengths fail in the script reader before the scriptSig check.
            with self.assertRaises((EmbitError, ValueError)):
                PSBT.parse(bytes(mutant))
            with self.assertRaises(PSBTError):
                PSBTView.view(BytesIO(bytes(mutant)))

    def bit_flip_mutants(self, base):
        """Every single-bit flip, then fixed pseudo-random 2 and 3 bit flips."""
        for position in range(len(base) * 8):
            yield [position]
        state = 0x9E3779B9
        for count in (2, 3):
            for _ in range(500):
                flips = []
                for _ in range(count):
                    # LCG instead of random: the corpus must not depend on
                    # the interpreter (CPython / MicroPython) or its version
                    state = (state * 1103515245 + 12345) & 0x7FFFFFFF
                    flips.append(state % (len(base) * 8))
                yield flips

    def view_summary(self, payload):
        """Walks a PSBTView the way a signer does and returns what it saw."""
        view = PSBTView.view(BytesIO(payload))
        for i in range(view.num_inputs):
            view.input(i)
        for i in range(view.num_outputs):
            view.output(i)
        return (
            view.tx_version,
            view.locktime,
            [view.vin(i).serialize() for i in range(view.num_inputs)],
            [view.vout(i).serialize() for i in range(view.num_outputs)],
        )

    def test_bit_flips_never_reinterpret(self):
        # Corrupted transport data must be either rejected or parsed as exactly
        # the bytes given: no repairs, and both parsers see the same transaction.
        tx = Transaction(
            vin=[TransactionInput(bytes(range(32)), 0, sequence=0xFFFFFFFE)],
            vout=[
                TransactionOutput(
                    value,
                    Script(b"\x76\xa9\x14" + bytes(range(n, n + 20)) + b"\x88\xac"),
                )
                for n, value in ((0, 99999699), (20, 402653184))
            ],
            locktime=0x0701,
        )
        base = PSBT(tx).serialize()
        accepted = rejected = 0
        for flips in self.bit_flip_mutants(base):
            mutant = bytearray(base)
            for position in flips:
                mutant[position // 8] ^= 1 << (position % 8)
            mutant = bytes(mutant)
            if mutant == base:
                continue
            try:
                psbt = PSBT.parse(mutant)
            except (EmbitError, ValueError):
                psbt = None
            try:
                seen = self.view_summary(mutant)
            except (EmbitError, ValueError):
                seen = None
            if psbt is None:
                self.assertEqual(seen, None, "only the view accepts %r" % flips)
                rejected += 1
                continue
            accepted += 1
            self.assertEqual(psbt.serialize(), mutant, "repaired %r" % flips)
            expected = (
                psbt.tx.version,
                psbt.tx.locktime,
                [vin.serialize() for vin in psbt.tx.vin],
                [vout.serialize() for vout in psbt.tx.vout],
            )
            self.assertEqual(seen, expected, "parsers disagree on %r" % flips)
        # Flips inside opaque fields (txid, amounts, hashes) are undetectable,
        # flips in lengths, counts and framing must all be caught.
        self.assertTrue(accepted > 0)
        self.assertTrue(rejected > 0)

    def test_truncated_global_tx_psbt_is_rejected(self):
        # Declares a 117 byte global transaction that needs 119: the locktime
        # is cut short. Used to parse as a valid PSBT with another locktime.
        payload = a2b_base64(
            "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+"
            "////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UvKwIAAAAYAAAAABl2qRQ5"
            "RIJtUF/J8tJ37TUDq/eSSI9aJ8GAAQcAAAAA"
        )
        with self.assertRaises(EmbitError):
            PSBT.parse(payload)
        with self.assertRaises(PSBTError):
            PSBTView.view(BytesIO(payload))

    def test_liquid_global_tx_scriptsig_must_be_empty(self):
        asset = bytes([1]) + bytes(range(32))
        for script_sig, ok in ((b"", True), (b"\x51", False)):
            tx = LTransaction(
                vin=[LTransactionInput(bytes(range(32)), 1, Script(script_sig))],
                vout=[LTransactionOutput(asset, 42, Script(b"\x51"))],
            )
            raw = tx.serialize()
            view = GlobalLTransactionView(BytesIO(raw), 0, len(raw))
            if ok:
                self.assertEqual(view.num_vout, 1)
                self.assertEqual(view.vout(0).value, 42)
                self.assertEqual(view.vin(0).serialize(), tx.vin[0].serialize())
            else:
                for access in (lambda v: v.num_vout, lambda v: v.vin(0)):
                    view = GlobalLTransactionView(BytesIO(raw), 0, len(raw))
                    with self.assertRaises(PSBTError):
                        access(view)

    def test_bounded_view_short_reads_and_output_length(self):
        raw = self.transaction().serialize()
        with self.assertRaises(PSBTError):
            _ = GlobalTransactionView(TrackingStream(raw, 0), 0, len(raw)).version
        # Output script length extends beyond the declared transaction value.
        raw = raw[:55] + b"\x09" + raw[56:]
        for access in (lambda v: v.locktime, lambda v: v.vout(0)):
            stream = TrackingStream(raw + bytes(20))
            with self.assertRaises(PSBTError):
                access(GlobalTransactionView(stream, 0, len(raw)))
            self.assertTrue(stream.tell() <= len(raw))
