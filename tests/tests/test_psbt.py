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


def _fee_attack_fixture(script_type="p2wpkh"):
    """Two synthetic 1 BTC inputs; neither test keys nor transactions hold funds."""
    root = HDKey.from_seed(bytes(range(32)))
    pubs = [root.derive([i]).get_public_key() for i in range(2)]
    witness_scripts = [
        script.multisig(1, [pub]) if script_type == "p2wsh" else None for pub in pubs
    ]
    redeem_scripts = [
        script.p2wpkh(pub) if script_type == "p2sh-p2wpkh" else None for pub in pubs
    ]
    scripts = [
        (
            script.p2wsh(witness_scripts[i])
            if script_type == "p2wsh"
            else (
                script.p2sh(redeem_scripts[i])
                if script_type == "p2sh-p2wpkh"
                else script.p2wpkh(pubs[i])
            )
        )
        for i in range(2)
    ]
    previous = [
        Transaction(
            vin=[TransactionInput(bytes([i + 1]) * 32, 0)],
            vout=[TransactionOutput(100_000_000, scripts[i])],
        )
        for i in range(2)
    ]
    honest = PSBT(
        Transaction(
            vin=[TransactionInput(tx.txid(), 0) for tx in previous],
            vout=[
                TransactionOutput(
                    100_010_000, script.p2wpkh(root.derive([2]).get_public_key())
                )
            ],
        )
    )
    for i, inp in enumerate(honest.inputs):
        inp.non_witness_utxo = previous[i]
        inp.witness_utxo = previous[i].vout[0]
        inp.witness_script = witness_scripts[i]
        inp.redeem_script = redeem_scripts[i]
        inp.bip32_derivations[pubs[i]] = DerivationPath(root.my_fingerprint, [i])

    requests = []
    for values in ((100_000_000, 20_000), (20_000, 100_000_000)):
        request = PSBT.parse(honest.serialize())
        for i, inp in enumerate(request.inputs):
            inp.non_witness_utxo = None
            inp.witness_utxo = TransactionOutput(values[i], scripts[i])
        requests.append(request)
    return root, honest, requests


def _uncompressed_legacy_fixture():
    root = HDKey.from_seed(bytes(range(32)))
    pub = root.derive([0]).get_public_key()
    pub.compressed = False
    previous = Transaction(
        vin=[TransactionInput(b"\x01" * 32, 0)],
        vout=[TransactionOutput(10_000, script.p2pkh(pub))],
    )
    psbt = PSBT(
        Transaction(
            vin=[TransactionInput(previous.txid(), 0)],
            vout=[TransactionOutput(9_000, script.p2wpkh(root.get_public_key()))],
        )
    )
    psbt.inputs[0].non_witness_utxo = previous
    psbt.inputs[0].bip32_derivations[pub] = DerivationPath(root.my_fingerprint, [0])
    return root, PSBT.parse(psbt.serialize())


def _assert_signature_mixing(testcase, honest, requests, signed_inputs):
    """A false amount spoils its own signature, but not the other input's."""
    for request in requests:
        testcase.assertEqual(request.tx.serialize(), honest.tx.serialize())
        testcase.assertEqual(request.fee(verify_utxos=False), 10_000)

    validity = []
    for inputs in signed_inputs:
        valid = []
        for i, inp in enumerate(inputs):
            pub = next(iter(honest.inputs[i].bip32_derivations))
            sig = inp.partial_sigs[pub]
            testcase.assertEqual(sig[-1], SIGHASH.ALL)
            valid.append(pub.verify(ec.Signature.parse(sig[:-1]), honest.sighash(i)))
        validity.append(valid)
    testcase.assertEqual(validity, [[True, False], [False, True]])

    mixed = PSBT.parse(honest.serialize())
    for i, inp in enumerate(mixed.inputs):
        pub = next(iter(inp.bip32_derivations))
        sig = signed_inputs[i][i].partial_sigs[pub]
        inp.partial_sigs[pub] = sig
        testcase.assertTrue(pub.verify(ec.Signature.parse(sig[:-1]), mixed.sighash(i)))
    testcase.assertTrue(mixed.verify())
    testcase.assertEqual(mixed.tx.serialize(), honest.tx.serialize())
    testcase.assertEqual(mixed.fee(), 99_990_000)


class PSBTTest(TestCase):

    def test_unchecked_option_requires_an_explicit_boolean(self):
        """A non-bool such as 0 or None must not silently disable UTXO checks.

        Breaking change: verify_utxos accepts only True or False; anything else raises
        PSBTError.
        """
        root, _, requests = _fee_attack_fixture()
        for value in (None, 0, "False"):
            request = requests[0]
            for operation in (
                lambda: request.fee(verify_utxos=value),
                lambda: request.sign_with(root, verify_utxos=value),
            ):
                with self.assertRaises(PSBTError) as error:
                    operation()
                self.assertEqual(str(error.exception), "verify_utxos must be a boolean")
            self.assertTrue(all(not inp.partial_sigs for inp in request.inputs))

    def test_default_fee_rejects_missing_proofs(self):
        """A SegWit v0 witness_utxo amount is unauthenticated, so fee() cannot trust it.

        Breaking change: fee() defaults to verify_utxos=True and raises without
        non_witness_utxo.
        """
        for script_type in ("p2wpkh", "p2sh-p2wpkh", "p2wsh"):
            _, _, requests = _fee_attack_fixture(script_type)
            for request in requests:
                with self.assertRaises(PSBTError) as error:
                    request.fee()
                self.assertEqual(str(error.exception), "Missing non_witness_utxo")

    def test_default_signing_rejects_missing_proofs(self):
        """Signing unproven SegWit v0 amounts enables the two-request fee attack.

        Breaking change: sign_with() defaults to verify_utxos=True and raises before
        signing without non_witness_utxo.
        """
        for script_type in ("p2wpkh", "p2sh-p2wpkh", "p2wsh"):
            root, _, requests = _fee_attack_fixture(script_type)
            for request in requests:
                with self.assertRaises(PSBTError) as error:
                    request.sign_with(root)
                self.assertEqual(str(error.exception), "Missing non_witness_utxo")
                self.assertTrue(all(not inp.partial_sigs for inp in request.inputs))

    def test_default_signing_verifies_inputs_it_does_not_sign(self):
        """The fee depends on every input, not only those this key signs.

        Breaking change: sign_with() requires proofs for foreign inputs too.
        """
        root, honest, _ = _fee_attack_fixture()
        key = root.derive([0]).key
        honest.inputs[1].non_witness_utxo = None
        with self.assertRaises(PSBTError) as error:
            honest.sign_with(key)
        self.assertEqual(str(error.exception), "Missing non_witness_utxo")
        self.assertTrue(all(not inp.partial_sigs for inp in honest.inputs))

    def test_batch_signing_skips_foreign_input_without_signing_script(self):
        """Co-signers' inputs may carry no scripts; they are not the signer's to check.

        Breaking change: script commitments are now enforced, but inputs without the
        signer's key are still skipped, not rejected.
        """
        for script_type in ("p2wsh", "p2sh-p2wpkh"):
            root, honest, _ = _fee_attack_fixture(script_type)
            key = root.derive([0]).key
            honest.inputs[1].witness_script = None
            honest.inputs[1].redeem_script = None
            honest.inputs[1].bip32_derivations = {}
            sc = honest.inputs[0].signing_script
            if sc.script_type() == "p2wpkh":
                sc = script.p2pkh_from_p2wpkh(sc)
            expected = honest.tx.sighash_segwit(0, sc, honest.inputs[0].utxo.value)
            for compress in (CompressMode.KEEP_ALL, CompressMode.PARTIAL):
                for signer in (key, root):
                    request = PSBT.parse(honest.serialize(), compress=compress)
                    self.assertTrue(request.verify())
                    self.assertEqual(request.fee(), 99_990_000)
                    self.assertEqual(request.sign_with(signer), 1)
                    pub = key.get_public_key()
                    sig = request.inputs[0].partial_sigs[pub]
                    self.assertTrue(pub.verify(ec.Signature.parse(sig[:-1]), expected))
                    self.assertFalse(request.inputs[1].partial_sigs)

    def test_defaults_reverify_mutated_utxo(self):
        """A proof checked once must not cover a witness_utxo edited afterwards.

        Breaking change: fee() and sign_with() re-verify on every call and raise on a
        conflicting witness_utxo.
        """
        root, honest, requests = _fee_attack_fixture()
        self.assertTrue(honest.verify())
        honest.inputs[1].witness_utxo = requests[0].inputs[1].witness_utxo
        for operation in (honest.fee, lambda: honest.sign_with(root)):
            with self.assertRaises(PSBTError) as error:
                operation()
            self.assertEqual(
                str(error.exception),
                "Witness UTXO does not match previous transaction",
            )
        self.assertTrue(all(not inp.partial_sigs for inp in honest.inputs))

    def test_defaults_reject_wrong_previous_transaction(self):
        """A previous transaction with another txid proves nothing about this input.

        Breaking change: fee() and sign_with() raise on a txid mismatch by default.
        """
        root, honest, _ = _fee_attack_fixture()
        honest.inputs[1].non_witness_utxo = honest.inputs[0].non_witness_utxo
        for operation in (honest.fee, lambda: honest.sign_with(root)):
            with self.assertRaises(PSBTError) as error:
                operation()
            self.assertEqual(
                str(error.exception),
                "Previous txid doesn't match non_witness_utxo txid",
            )
        self.assertTrue(all(not inp.partial_sigs for inp in honest.inputs))

    def test_defaults_reject_invalid_previous_output_index(self):
        """An index outside the previous transaction or uint32 selects no proven amount.

        Breaking change: verify() raises PSBTError instead of IndexError or accepting
        it.
        """
        root, honest, _ = _fee_attack_fixture()
        for index in (-1, 1, 0x100000000):
            request = PSBT.parse(honest.serialize())
            request.inputs[1].vout = index
            for operation in (request.fee, lambda: request.sign_with(root)):
                with self.assertRaises(PSBTError):
                    operation()
            self.assertTrue(all(not inp.partial_sigs for inp in request.inputs))

    def test_cached_proof_cannot_authorize_mutated_output(self):
        """PARTIAL compression keeps only the spent output; edits must be caught.

        Breaking change: verify() checks a hash over the cached output and its index.
        """
        root, honest, _ = _fee_attack_fixture()
        for change in ("amount", "index"):
            request = PSBT.parse(honest.serialize(), compress=CompressMode.PARTIAL)
            self.assertTrue(request.verify())
            if change == "amount":
                request.inputs[1].utxo.value = 20_000
                request.inputs[1].witness_utxo.value = 20_000
            else:
                request.inputs[1].vout = 1
            for operation in (request.fee, lambda: request.sign_with(root)):
                with self.assertRaises(PSBTError):
                    operation()
            self.assertFalse(request.is_verified)
            self.assertTrue(all(not inp.partial_sigs for inp in request.inputs))

    def test_segwit_v0_signature_mixing_evidence(self):
        """The explicit unchecked path remains unsafe for offline fee approval.

        Breaking change: this attack is why signing and fee() default to
        verify_utxos=True; verify_utxos=False keeps the old, unsafe behavior.
        """
        for script_type in ("p2wpkh", "p2sh-p2wpkh", "p2wsh"):
            root, honest, requests = _fee_attack_fixture(script_type)
            signed_inputs = []
            for request in requests:
                self.assertFalse(request.verify(ignore_missing=True))
                self.assertEqual(request.sign_with(root, verify_utxos=False), 2)
                signed_inputs.append(request.inputs)
            _assert_signature_mixing(self, honest, requests, signed_inputs)

    def test_script_commitments_before_signing(self):
        """A redeem or witness script that does not hash to the UTXO yields a signature
        over the wrong script.

        Breaking change: signing raises on a missing or mismatched redeem_script or
        witness_script instead of signing.
        """
        for script_type, field, label in (
            ("p2sh-p2wpkh", "redeem_script", "Redeem"),
            ("p2wsh", "witness_script", "Witness"),
        ):
            for missing in (False, True):
                root, honest, _ = _fee_attack_fixture(script_type)
                setattr(
                    honest.inputs[0],
                    field,
                    None if missing else getattr(honest.inputs[1], field),
                )
                with self.assertRaises(PSBTError) as error:
                    honest.sign_with(root)
                expected = (
                    "Missing " + field.replace("_", " ")
                    if missing
                    else label + " script does not match input UTXO"
                )
                self.assertEqual(str(error.exception), expected)
                self.assertTrue(all(not inp.partial_sigs for inp in honest.inputs))

    def test_derived_key_must_belong_to_script(self):
        """A matching fingerprint does not prove the key is in the input's script.

        Breaking change: derived keys absent from the script are no longer used to sign.
        """
        root, honest, _ = _fee_attack_fixture()
        foreign = root.derive([2]).get_public_key()
        honest.inputs[0].bip32_derivations = {
            foreign: DerivationPath(root.my_fingerprint, [2])
        }
        honest.inputs[1].bip32_derivations = {}
        self.assertEqual(honest.sign_with(root), 0)
        self.assertTrue(all(not inp.partial_sigs for inp in honest.inputs))

    def test_derived_key_requires_full_sec_match(self):
        """An x-only match also accepts the negated key, a different ECDSA key.

        Breaking change: non-Taproot derivation checks compare the full compressed SEC;
        a parity mismatch raises PSBTError.
        """
        for compressed in (True, False):
            root, honest, _ = _fee_attack_fixture()
            pub = root.derive([0]).get_public_key()
            negated = ec.PublicKey.parse(bytes([5 - pub.sec()[0]]) + pub.sec()[1:])
            negated.compressed = compressed
            honest.inputs[0].bip32_derivations = {
                negated: DerivationPath(root.my_fingerprint, [0])
            }
            with self.assertRaises(PSBTError) as error:
                honest.sign_with(root)
            self.assertEqual(str(error.exception), "Derivation path doesn't look right")
            self.assertTrue(all(not inp.partial_sigs for inp in honest.inputs))

    def test_sign_uncompressed_legacy_derivation(self):
        """Non-regression for the stricter derivation check.

        Breaking change: the full-SEC comparison must still accept uncompressed legacy
        keys.
        """
        root, psbt = _uncompressed_legacy_fixture()
        self.assertTrue(psbt.verify())
        self.assertEqual(psbt.fee(), 1_000)
        # Legacy P2PKH permits uncompressed keys; BIP32 derives the same point
        # compressed. Comparing SEC formats must not reject a valid derivation.
        self.assertEqual(psbt.sign_with(root), 1)
        pub = next(iter(psbt.inputs[0].bip32_derivations))
        sig = psbt.inputs[0].partial_sigs[pub]
        self.assertEqual(sig[-1], SIGHASH.ALL)
        self.assertTrue(pub.verify(ec.Signature.parse(sig[:-1]), psbt.sighash(0)))

    def test_legacy_witness_utxo_cannot_produce_invalid_signature(self):
        """Reject misplaced witness metadata or sign with the legacy algorithm.

        Breaking change: SegWit detection no longer relies on witness_utxo being
        present, so a P2PKH input is never signed with the BIP143 sighash.
        """
        root, psbt = _uncompressed_legacy_fixture()
        inp = psbt.inputs[0]
        inp.witness_utxo = inp.non_witness_utxo.vout[inp.vout]
        expected = psbt.tx.sighash_legacy(
            0, inp.non_witness_utxo.vout[inp.vout].script_pubkey, SIGHASH.ALL
        )
        try:
            count = psbt.sign_with(root)
        except PSBTError:
            self.assertFalse(inp.partial_sigs)
        else:
            self.assertEqual(count, 1)
            pub = next(iter(inp.bip32_derivations))
            sig = inp.partial_sigs[pub]
            self.assertEqual(sig[-1], SIGHASH.ALL)
            self.assertTrue(
                pub.verify(ec.Signature.parse(sig[:-1]), expected),
                "P2PKH signature does not verify against the legacy sighash",
            )

    def test_verify_requires_every_input_proof(self):
        """An optional proof check is not permission to trust the displayed fee.

        Breaking change: verify(), fee() and sign_with() raise when any input lacks
        non_witness_utxo.
        """
        root, honest, _ = _fee_attack_fixture()
        for missing in range(2):
            request = PSBT.parse(honest.serialize())
            request.inputs[missing].non_witness_utxo = None
            self.assertFalse(request.verify(ignore_missing=True))
            for operation in (
                request.verify,
                request.fee,
                lambda: request.sign_with(root),
            ):
                with self.assertRaises(PSBTError) as error:
                    operation()
                self.assertEqual(str(error.exception), "Missing non_witness_utxo")
                self.assertTrue(all(not inp.partial_sigs for inp in request.inputs))

    def test_verify_rejects_conflicting_witness_utxo(self):
        """Two amounts for one input are what the fee attack relies on.

        Breaking change: verify() raises when witness_utxo differs from the output in
        non_witness_utxo.
        """
        root, honest, requests = _fee_attack_fixture()
        for conflict in ("amount", "script"):
            request = PSBT.parse(honest.serialize())
            request.inputs[1].witness_utxo = (
                requests[0].inputs[1].witness_utxo
                if conflict == "amount"
                else TransactionOutput(
                    100_000_000, script.p2wpkh(root.derive([2]).get_public_key())
                )
            )
            for compress in (CompressMode.KEEP_ALL, CompressMode.PARTIAL):
                parsed = PSBT.parse(request.serialize(), compress=compress)
                with self.assertRaises(PSBTError) as error:
                    parsed.verify()
                self.assertEqual(
                    str(error.exception),
                    "Witness UTXO does not match previous transaction",
                )

    def test_verified_fee_before_signing(self):
        """Positive control: a PSBT with every previous transaction passes the default
        fee() and signing.

        Breaking change: this is the input shape callers must now supply by default.
        """
        root, honest, _ = _fee_attack_fixture()
        for compress in (CompressMode.KEEP_ALL, CompressMode.PARTIAL):
            request = PSBT.parse(honest.serialize(), compress=compress)
            self.assertTrue(request.verify())
            self.assertEqual(request.fee(), 99_990_000)
            self.assertEqual(request.sign_with(root), 2)
            for i, inp in enumerate(request.inputs):
                pub = next(iter(inp.bip32_derivations))
                sig = inp.partial_sigs[pub]
                self.assertTrue(
                    pub.verify(ec.Signature.parse(sig[:-1]), honest.sighash(i))
                )

    def test_previous_output_errors_name_their_cause(self):
        """Pin the error text of the new InputScope.verify() output checks.

        Breaking change: verify() now rejects a bad output index and a mutated
        cached output itself. Before, an index past the previous transaction
        surfaced as IndexError and a mutated cached output was trusted. Callers
        that match on error text see these PSBTError messages instead.
        """
        root, honest, _ = _fee_attack_fixture()
        for index, message in (
            # The index is in range for a uint32 but not for the previous tx.
            (1, "Previous output index out of range"),
            # The index cannot be serialized as a uint32 at all.
            (-1, "Invalid previous output index"),
            (0x100000000, "Invalid previous output index"),
        ):
            request = PSBT.parse(honest.serialize())
            request.inputs[1].vout = index
            for operation in (request.fee, lambda: request.sign_with(root)):
                with self.assertRaises(PSBTError) as error:
                    operation()
                self.assertEqual(str(error.exception), message)
            self.assertTrue(all(not inp.partial_sigs for inp in request.inputs))

        # PARTIAL compression keeps only the spent output and a hash of it;
        # editing that output after parsing must not pass verification.
        request = PSBT.parse(honest.serialize(), compress=CompressMode.PARTIAL)
        request.inputs[1].utxo.value = 20_000
        with self.assertRaises(PSBTError) as error:
            request.fee()
        self.assertEqual(
            str(error.exception), "Cached previous output does not match input"
        )

    def test_tapkey_helper_rejects_input_scope_not_in_transaction(self):
        """sign_input_with_tapkey() checks a caller-supplied scope by default.

        Breaking change: the helper now defaults to verify_utxos=True. A scope
        passed as `inp` must have the same outpoint and UTXO as the PSBT's own
        input, so a caller cannot get a signature over metadata the
        transaction-wide check never saw.
        """
        root, honest, requests = _fee_attack_fixture()
        key = root.derive([0]).key

        # A valid scope, but for another outpoint.
        foreign = PSBT.parse(honest.serialize()).inputs[1]
        # The right outpoint, but a UTXO amount that differs from the proof.
        false_amount = PSBT.parse(requests[1].serialize()).inputs[0]
        for scope in (foreign, false_amount):
            with self.assertRaises(PSBTError) as error:
                honest.sign_input_with_tapkey(key, 0, inp=scope)
            self.assertEqual(
                str(error.exception), "Input scope does not match transaction"
            )
            self.assertIsNone(scope.taproot_key_sig)

    def test_update_clears_verification_before_unchecked_fee(self):
        """InputScope.update() drops the verified flag of a merged input.

        Breaking change: is_verified used to stay True after a merge, even when
        the merged witness_utxo disagreed with the verified proof. Now the
        merged input counts as unverified: the default fee() re-checks it and
        fails, while fee(verify_utxos=False) reports the merged amount
        unchecked. That unchecked value is exactly the attack the default
        prevents.
        """
        _, honest, requests = _fee_attack_fixture()
        self.assertTrue(honest.verify())
        self.assertEqual(honest.fee(), 99_990_000)

        # A host-supplied scope that only claims a 20_000 sat witness_utxo.
        honest.inputs[1].update(requests[0].inputs[1])
        self.assertFalse(honest.inputs[1].is_verified)
        self.assertFalse(honest.is_verified)
        # The previous transaction survives: the merged scope carried no proof.
        self.assertIsNotNone(honest.inputs[1].non_witness_utxo)

        self.assertEqual(honest.fee(verify_utxos=False), 10_000)
        with self.assertRaises(PSBTError) as error:
            honest.fee()
        self.assertEqual(
            str(error.exception), "Witness UTXO does not match previous transaction"
        )

    def test_sign_with_failure_can_leave_earlier_signatures(self):
        """sign_with() is not atomic when a later input fails its script check.

        Breaking change: an input whose bip32 derivation matches the signer but
        whose witness_script is missing now raises instead of being skipped.
        The UTXO preflight runs before any signature, but script commitments
        are checked per input. Inputs signed before the failing one keep their
        signatures, so a caller must discard the PSBT after this error.
        This test records current behavior. If a script preflight is added,
        change the last assertions to expect no signatures at all.
        """
        root, honest, _ = _fee_attack_fixture("p2wsh")
        honest.inputs[1].witness_script = None
        with self.assertRaises(PSBTError) as error:
            honest.sign_with(root)
        self.assertEqual(str(error.exception), "Missing witness script")
        self.assertEqual(len(honest.inputs[0].partial_sigs), 1)
        self.assertFalse(honest.inputs[1].partial_sigs)

    def test_missing_utxo_errors(self):
        """An input without UTXO data has no signing script and no UTXO."""
        _, honest, _ = _fee_attack_fixture()
        psbt = PSBT(honest.tx)
        with self.assertRaises(PSBTError) as error:
            psbt.inputs[0].signing_script
        self.assertEqual(str(error.exception), "Missing input UTXO")
        with self.assertRaises(PSBTError) as error:
            psbt.utxo(1)
        self.assertEqual(str(error.exception), "Missing previous utxo on input 1")

    def test_sign_with_descriptor_keys(self):
        """A public descriptor key signs nothing; a WIF key signs its own
        input; an extended key with an origin signs the inputs whose
        derivations start with that origin."""
        root, honest, _ = _fee_attack_fixture()
        child = root.derive([0])
        origin = "[%s/0]" % hexlify(root.my_fingerprint).decode()
        for key, signed in (
            (Key.from_string(root.to_public().to_base58()), 0),
            (Key.from_string(child.key.wif()), 1),
            (Key.from_string(origin + child.to_base58()), 1),
        ):
            psbt = PSBT.parse(honest.serialize())
            self.assertEqual(psbt.sign_with(key), signed)
            self.assertFalse(psbt.inputs[1].partial_sigs)
            if signed:
                pub = child.get_public_key()
                sig = psbt.inputs[0].partial_sigs[pub]
                self.assertTrue(
                    pub.verify(ec.Signature.parse(sig[:-1]), psbt.sighash(0))
                )

    def test_default_sighash_signs_segwit_with_all(self):
        """SIGHASH_DEFAULT is Taproot's (BIP341); a SegWit v0 input that asks
        for it is signed with SIGHASH_ALL."""
        root, honest, _ = _fee_attack_fixture()
        honest.inputs[0].sighash_type = SIGHASH.DEFAULT
        self.assertEqual(honest.sign_with(root), 2)
        pub = root.derive([0]).get_public_key()
        sig = honest.inputs[0].partial_sigs[pub]
        self.assertEqual(sig[-1], SIGHASH.ALL)
        self.assertTrue(pub.verify(ec.Signature.parse(sig[:-1]), honest.sighash(0)))

    def test_hex_string_round_trip(self):
        """to_string("hex") gives the serialization in hex, which
        from_string() reads back."""
        _, honest, _ = _fee_attack_fixture()
        text = honest.to_string("hex")
        self.assertEqual(text, hexlify(honest.serialize()).decode())
        self.assertEqual(PSBT.from_string(text).serialize(), honest.serialize())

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
