from .. import compact
from ..psbt import PSBTError
from ..psbtview import GlobalTransactionView, PSBTView
from ..transaction import SIGHASH
from .pset import LInputScope, LOutputScope
from .transaction import LSIGHASH, LTransactionInput, LTransactionOutput
import hashlib

# Names that `from ..psbtview import *` and `from .pset import *` used to
# bring in: they stay importable from this module.
from ..base import EmbitBase as EmbitBase, EmbitError as EmbitError
from ..psbt import (
    CompressMode as CompressMode,
    DerivationPath as DerivationPath,
    InputScope as InputScope,
    OutputScope as OutputScope,
    PSBT as PSBT,
    PSBTScope as PSBTScope,
    read_string as read_string,
    ser_string as ser_string,
    skip_string as skip_string,
)
from ..psbtview import read_write as read_write
from ..script import Script as Script, Witness as Witness
from ..transaction import (
    Transaction as Transaction,
    TransactionError as TransactionError,
    TransactionInput as TransactionInput,
    TransactionOutput as TransactionOutput,
    hash_amounts as hash_amounts,
    hash_script_pubkeys as hash_script_pubkeys,
)
from .pset import PSET as PSET
from .transaction import (
    AssetIssuance as AssetIssuance,
    LTransaction as LTransaction,
    Proof as Proof,
    RangeProof as RangeProof,
    TxInWitness as TxInWitness,
    TxOutWitness as TxOutWitness,
    unblind as unblind,
)


def skip_commitment(stream):
    c = stream.read(1)
    if len(c) != 1:
        raise PSBTError("Unexpected end of stream")
    if c == b"\x00":  # None
        return 1
    if c == b"\x01":  # unconfidential
        stream.seek(8, 1)
        return 9
    # confidential
    stream.seek(32, 1)
    return 33


class GlobalLTransactionView(GlobalTransactionView):
    """
    Global liquid transaction in PSET is
    - unsigned (with empty scriptsigs)
    - doesn't have witness
    """

    NUM_VIN_OFFSET = 5  # version + marker

    def __init__(self, *args, **kwargs):
        self._num_vout_offset = None
        super().__init__(*args, **kwargs)

    @property
    def num_vout_offset(self):
        if self._num_vout_offset is None:
            off = self.vin0_offset
            self.stream.seek(off)
            # skip vins
            for _ in range(self.num_vin):
                off += self._skip_input()
            self._num_vout_offset = off
        return self._num_vout_offset

    @property
    def num_vout(self):
        if self._num_vout is None:
            self.stream.seek(self.num_vout_offset)
            self._num_vout = compact.read_size(self.stream)
        return self._num_vout

    @property
    def vout0_offset(self):
        if self._vout0_offset is None:
            self._vout0_offset = self.num_vout_offset + len(
                compact.to_bytes(self.num_vout)
            )
        return self._vout0_offset

    def _check_inputs(self):
        # inputs are variable-sized here: _skip_input() checks each of them
        _ = self.num_vout_offset

    def vin(self, i):
        if i < 0 or i >= self.num_vin:
            raise PSBTError("Invalid input index")
        self._check_inputs()
        self.stream.seek(self.vin0_offset)
        for _ in range(i):
            self._skip_input()
        return LTransactionInput.read_from(self.stream)

    def _skip_input(self):
        off = 32 + 4 + 5
        self.stream.seek(32, 1)  # txid
        vout = int.from_bytes(self.stream.read(4), "little")
        # the fixed input size only holds for an empty scriptsig
        if self.stream.read(1) != b"\x00":
            raise PSBTError("Global transaction input has a non-empty scriptSig")
        self.stream.seek(4, 1)  # sequence
        # the peg-in flag (bit 30) adds no fields, the issuance flag (bit 31) does
        if vout != 0xFFFFFFFF:
            has_issuance = vout & (1 << 31) != 0
            if has_issuance:
                self.stream.seek(32 + 32, 1)  # nonce, entropy
                off += 64
                off += skip_commitment(self.stream)  # amount commitment
                off += skip_commitment(self.stream)  # token commitment
        return off

    def _skip_output(self):
        """Seeks over one output"""
        self.stream.seek(33, 1)  # asset
        c = self.stream.read(1)
        if c != b"\x01":
            self.stream.seek(32, 1)  # confidential
        else:
            self.stream.seek(8, 1)  # unconfidential
        c = self.stream.read(1)
        if c != b"\x00":
            self.stream.seek(32, 1)  # ecdh_pubkey
        size = compact.read_size(self.stream)
        self.stream.seek(size, 1)  # scriptpubkey

    def vout(self, i):
        if i < 0 or i >= self.num_vout:
            raise PSBTError("Invalid input index")
        self.stream.seek(self.vout0_offset)
        n = i
        while n:
            self._skip_output()
            n -= 1
        return LTransactionOutput.read_from(self.stream)


class PSETView(PSBTView):
    """
    Constructor shouldn't be used directly. PSBTView.view_from(stream) should be
    used instead.
    Either version should be 2 or tx_offset should be int, otherwise you get an error
    """

    MAGIC = b"pset\xff"
    PSBTIN_CLS = LInputScope
    PSBTOUT_CLS = LOutputScope
    TX_CLS = GlobalLTransactionView
    # Elements commitments differ from BIP341: requested checks stay strict
    _WITNESS_ONLY_TAPROOT = False

    def fee(self, verify_utxos: bool = False) -> int:
        raise NotImplementedError("Use PSET.fee(): Liquid fees are explicit outputs")

    def _pin_outputs(self):
        # Elements outputs are blinded and hashed by hash_outputs() below;
        # the Bitcoin output pinning does not apply.
        pass

    def sign_input(
        self,
        i,
        root,
        sig_stream,
        sighash=SIGHASH.DEFAULT,
        extra_scope_data=None,
        verify_utxos: bool = False,
    ) -> int:
        return super().sign_input(
            i,
            root,
            sig_stream,
            sighash=sighash,
            extra_scope_data=extra_scope_data,
            verify_utxos=verify_utxos,
        )

    def sign_with(
        self, root, sig_stream, sighash=SIGHASH.DEFAULT, verify_utxos: bool = False
    ) -> int:
        return super().sign_with(
            root, sig_stream, sighash=sighash, verify_utxos=verify_utxos
        )

    def clear_cache(self):
        # cache for digests
        super().clear_cache()
        self._hash_rangeproofs = None
        self._hash_issuances = None

    def vin(self, i, compress=None):
        return self.input(i, True).vin

    def blinded_vin(self, i, compress=None):
        return self.input(i, compress).blinded_vin

    def vout(self, i, compress=None):
        return self.output(i, compress=compress).vout

    def blinded_vout(self, i, compress=None):
        return self.output(i, compress=compress).blinded_vout

    def hash_issuances(self):
        if self._hash_issuances is None:
            h = hashlib.sha256()
            for i in range(self.num_inputs):
                inp = self.input(i, compress=True)
                if inp.has_issuance:
                    inp.asset_issuance.hash_to(h)
                else:
                    h.update(b"\x00")
            self._hash_issuances = h.digest()
        return self._hash_issuances

    def _hash_to(self, h, size):
        while size > 32:
            h.update(self.stream.read(32))
            size -= 32
        h.update(self.stream.read(size))

    def hash_rangeproofs(self):
        if self._hash_rangeproofs is None:
            h = hashlib.sha256()
            for i in range(self.num_outputs):
                off = self.seek_to_scope(self.num_inputs + i)
                rangeproof_offset = self.seek_to_value(
                    b"\xfc\x04pset\x04", from_current=True
                )
                if not rangeproof_offset:
                    self.stream.seek(off)
                    rangeproof_offset = self.seek_to_value(
                        b"\xfc\x08elements\x04", from_current=True
                    )
                if not rangeproof_offset:
                    h.update(b"\x00")
                else:
                    size = compact.read_size(self.stream)
                    h.update(compact.to_bytes(size))
                    self._hash_to(h, size)

                self.stream.seek(off)
                surj_proof_offset = self.seek_to_value(
                    b"\xfc\x04pset\x05", from_current=True
                )
                if not surj_proof_offset:
                    self.stream.seek(off)
                    surj_proof_offset = self.seek_to_value(
                        b"\xfc\x08elements\x05", from_current=True
                    )
                if not surj_proof_offset:
                    h.update(b"\x00")
                else:
                    size = compact.read_size(self.stream)
                    h.update(compact.to_bytes(size))
                    self._hash_to(h, size)
            self._hash_rangeproofs = h.digest()
        return self._hash_rangeproofs

    def hash_outputs(self):
        if self._hash_outputs is None:
            h = hashlib.sha256()
            for i in range(self.num_outputs):
                out = self.blinded_vout(i)
                h.update(out.serialize())
            self._hash_outputs = h.digest()
        return self._hash_outputs

    def sighash_segwit(
        self,
        input_index,
        script_pubkey,
        value,
        sighash=(LSIGHASH.ALL | LSIGHASH.RANGEPROOF),
    ):
        if input_index < 0 or input_index >= self.num_inputs:
            raise PSBTError("Invalid input index")
        sh, anyonecanpay, hash_rangeproofs = LSIGHASH.check(sighash)
        inp = self.blinded_vin(input_index, compress=True)
        zero = b"\x00" * 32  # for sighashes
        h = hashlib.sha256()
        h.update(self.tx_version.to_bytes(4, "little"))
        if anyonecanpay:
            h.update(zero)
        else:
            h.update(hashlib.sha256(self.hash_prevouts()).digest())
        if anyonecanpay or sh in [SIGHASH.NONE, SIGHASH.SINGLE]:
            h.update(zero)
        else:
            h.update(hashlib.sha256(self.hash_sequence()).digest())
        h.update(hashlib.sha256(self.hash_issuances()).digest())
        h.update(bytes(reversed(inp.txid)))
        h.update(inp.vout.to_bytes(4, "little"))
        h.update(script_pubkey.serialize())
        if isinstance(value, int):
            h.update(b"\x01" + value.to_bytes(8, "big"))
        else:
            h.update(value)
        h.update(inp.sequence.to_bytes(4, "little"))
        if inp.has_issuance:
            inp.asset_issuance.hash_to(h)
        if sh not in [SIGHASH.NONE, SIGHASH.SINGLE]:
            h.update(hashlib.sha256(self.hash_outputs()).digest())
            if hash_rangeproofs:
                h.update(hashlib.sha256(self.hash_rangeproofs()).digest())
        elif sh == SIGHASH.SINGLE and input_index < self.num_outputs:
            h.update(
                hashlib.sha256(
                    hashlib.sha256(self.blinded_vout(input_index).serialize()).digest()
                ).digest()
            )
            if hash_rangeproofs:
                h.update(
                    hashlib.sha256(
                        hashlib.sha256(
                            self.blinded_vout(input_index).witness.serialize()
                        ).digest()
                    ).digest()
                )
        else:
            h.update(zero)
        h.update(self.locktime.to_bytes(4, "little"))
        h.update(sighash.to_bytes(4, "little"))
        return hashlib.sha256(h.digest()).digest()

    def sighash_legacy(self, input_index, script_pubkey, sighash=SIGHASH.ALL):
        raise NotImplementedError()

    def sighash_taproot(
        self, input_index, script_pubkeys, values, sighash=SIGHASH.DEFAULT
    ):
        """check out bip-341"""
        raise NotImplementedError()
