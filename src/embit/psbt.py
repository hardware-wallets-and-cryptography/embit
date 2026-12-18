from collections import OrderedDict
from .transaction import (
    Transaction,
    TransactionOutput,
    TransactionInput,
    SIGHASH,
    _read_exact,
)
from . import compact
from . import bip32
from . import ec
from . import hashes
from . import script
from .script import Script, Witness
from .base import EmbitBase, EmbitError

from binascii import b2a_base64, a2b_base64, hexlify, unhexlify
from io import BytesIO


class PSBTError(EmbitError):
    pass


def _validate_verify_utxos(value: object) -> None:
    if not isinstance(value, bool):
        raise PSBTError("verify_utxos must be a boolean")


def _commits_to_all_amounts(inp, sighash=None) -> bool:
    """Whether a signature for this input commits to every input's amount.

    True only for P2TR inputs signed without ANYONECANPAY: a BIP341 signature
    then commits to the amount and scriptPubKey of every input, so a false
    witness_utxo anywhere in the transaction makes it invalid. `sighash` is
    the requested sighash; None means the input's own PSBT sighash type.
    """
    utxo = inp.utxo
    if utxo is None or utxo.script_pubkey.script_type() != "p2tr":
        return False
    effective = inp.sighash_type if sighash is None else sighash
    return not (effective is not None and effective & SIGHASH.ANYONECANPAY)


class _BoundedReader:
    """Sequential PSBT value reader; never reads outside the declared value."""

    def __init__(self, stream, length):
        self.stream = stream
        self.remaining = length

    def read(self, size):
        if size < 0 or size > self.remaining:
            raise PSBTError("Read exceeds declared value length")
        data = self.stream.read(size)
        if len(data) != size:
            raise PSBTError("Incomplete PSBT value")
        self.remaining -= size
        return data

    def finish(self):
        if self.remaining:
            raise PSBTError("Trailing bytes in PSBT value")


class CompressMode:
    KEEP_ALL = 0
    CLEAR_ALL = 1
    PARTIAL = 2


_GLOBAL_V2_FIELDS = (b"\x02", b"\x03", b"\x04", b"\x05", b"\x06")
_GLOBAL_SINGLETON_FIELDS = (b"\x00",) + _GLOBAL_V2_FIELDS + (b"\xfb",)
_GLOBAL_FIXED_VALUE_LENGTHS = {
    b"\x02": 4,
    b"\x03": 4,
    b"\x06": 1,
    b"\xfb": 4,
}
_GLOBAL_COUNT_FIELDS = (b"\x04", b"\x05")


def _validate_global_key(key):
    if len(key) != 1 and key[:1] in _GLOBAL_SINGLETON_FIELDS:
        raise PSBTError("Invalid global field key")


def _validate_global_fields(version, has_tx, fields):
    if version == 2:
        if has_tx:
            raise PSBTError("Global TX field is not allowed in PSBTv2")
        for key in (b"\x02", b"\x04", b"\x05"):
            if key not in fields:
                raise PSBTError("Missing required PSBTv2 global field")
    else:
        if not has_tx:
            raise PSBTError("Global TX field is required in PSBTv0")
        if any(key in fields for key in _GLOBAL_V2_FIELDS):
            raise PSBTError("PSBTv2 global field is not allowed in PSBTv0")

    for key in _GLOBAL_FIXED_VALUE_LENGTHS:
        if key in fields and len(fields[key]) != _GLOBAL_FIXED_VALUE_LENGTHS[key]:
            raise PSBTError("Invalid global field length")
    for key in _GLOBAL_COUNT_FIELDS:
        if key in fields:
            try:
                count = compact.from_bytes(fields[key])
            except ValueError:
                raise PSBTError("Invalid global count") from None
            # like every count Bitcoin Core reads with ReadCompactSize()
            if count > compact.MAX_SIZE:
                raise PSBTError("Invalid global count")


def ser_string(stream, s: bytes) -> int:
    res = stream.write(compact.to_bytes(len(s))) + stream.write(s)  # type: int
    return res


def read_string(stream) -> bytes:
    size = compact.read_size(stream)
    s = stream.read(size)  # type: bytes
    if len(s) != size:
        raise PSBTError("Failed to read %d bytes" % size)
    return s


def skip_string(stream) -> int:
    size = compact.read_size(stream)
    stream.seek(size, 1)
    return len(compact.to_bytes(size)) + size


# nLockTime values below this are block heights, the others Unix timestamps
_LOCKTIME_THRESHOLD = 500000000


def _check_required_locktime(key: bytes, value: bytes):
    """BIP370: PSBT_IN_REQUIRED_TIME_LOCKTIME (0x11) holds a timestamp and
    PSBT_IN_REQUIRED_HEIGHT_LOCKTIME (0x12) a non-zero block height."""
    if len(value) != 4:
        raise PSBTError("Invalid required locktime length")
    locktime = int.from_bytes(value, "little")
    if key == b"\x11":
        valid = locktime >= _LOCKTIME_THRESHOLD
    else:
        valid = 0 < locktime < _LOCKTIME_THRESHOLD
    if not valid:
        raise PSBTError("Invalid required locktime")


def _check_taproot_sig(value: bytes):
    """BIP371: a Schnorr signature, with or without a sighash type byte."""
    if len(value) != 64 and len(value) != 65:
        raise PSBTError("Invalid taproot signature length")


def _check_partial_sig(sig: bytes):
    """BIP174: a DER signature and its sighash type, checked as Bitcoin Core's
    CheckSignatureEncoding() with DERSIG and STRICTENC: BIP66 strict DER and a
    defined sighash type. High S values are allowed, as in Core."""
    n = len(sig)
    # 30 <len> 02 <len R> <R> 02 <len S> <S> <sighash>
    valid = 9 <= n <= 73 and sig[0] == 0x30 and sig[1] == n - 3
    if valid:
        len_r = sig[3]
        valid = 5 + len_r < n and len_r + sig[5 + len_r] + 7 == n
    if valid:
        for start, length in ((4, len_r), (6 + len_r, sig[5 + len_r])):
            # a positive integer in its shortest encoding
            if sig[start - 2] != 0x02 or length == 0 or sig[start] & 0x80:
                valid = False
            elif length > 1 and sig[start] == 0 and not sig[start + 1] & 0x80:
                valid = False
    # SIGHASH_ALL, NONE or SINGLE, with or without ANYONECANPAY
    if not valid or (sig[-1] & 0x7F) not in (1, 2, 3):
        raise PSBTError("Invalid partial signature encoding")


def _read_tap_derivation(value: bytes):
    """Parses a Taproot BIP32 derivation value: (leaf hashes, DerivationPath)."""
    stream = BytesIO(value)
    leaf_hashes = []
    # every hash is read before the next one, so the count can't exceed the value
    for _ in range(compact.read_size(stream)):
        leaf = stream.read(32)
        if len(leaf) != 32:
            raise PSBTError("Invalid length of taproot leaf hashes")
        leaf_hashes.append(leaf)
    return leaf_hashes, DerivationPath.read_from(stream)


class DerivationPath(EmbitBase):
    def __init__(self, fingerprint: bytes, derivation: list[int]):
        self.fingerprint = fingerprint
        self.derivation = derivation

    def write_to(self, stream) -> int:
        r = stream.write(self.fingerprint)  # type: int
        for idx in self.derivation:
            r += stream.write(idx.to_bytes(4, "little"))
        return r

    @classmethod
    def read_from(cls, stream):
        # BIP174: a 4-byte fingerprint and 4 bytes per index
        fingerprint = stream.read(4)
        if len(fingerprint) != 4:
            raise PSBTError("Invalid derivation path length")
        derivation = []
        while True:
            r = stream.read(4)
            if len(r) == 0:
                break
            if len(r) < 4:
                raise PSBTError("Invalid derivation path length")
            derivation.append(int.from_bytes(r, "little"))
        return cls(fingerprint, derivation)


class PSBTScope(EmbitBase):
    V2_FIELDS = ()  # type: tuple[bytes, ...]

    def __init__(self, unknown: dict[bytes, bytes] | None = None):
        self.unknown = {} if unknown is None else unknown
        self.parse_unknowns()

    def write_to(self, stream, skip_separator=False, **kwargs) -> int:
        # unknown
        r = 0
        for key in self.unknown:
            r += ser_string(stream, key)
            r += ser_string(stream, self.unknown[key])
        # separator
        if not skip_separator:
            r += stream.write(b"\x00")
        return r

    def parse_unknowns(self):
        # go through all the unknowns and parse them
        for k in list(self.unknown):
            s = BytesIO()
            ser_string(s, self.unknown[k])
            s.seek(0)
            self.read_value(s, k)

    def _validate_key(self, key):
        if len(key) != 1 and key[:1] in self.V2_FIELDS:
            raise PSBTError("Invalid PSBTv2 field key")

    def read_value(self, stream, key, *args, **kwargs):
        # separator
        if len(key) == 0:
            return
        self._validate_key(key)
        value = read_string(stream)
        if key in self.unknown:
            raise PSBTError("Duplicated key")
        self.unknown[key] = value

    def update(self, other):
        self.unknown.update(other.unknown)

    @classmethod
    def read_from(cls, stream, *args, **kwargs):
        version = kwargs.pop("version", None)
        res = cls({}, *args, **kwargs)
        while True:
            key = read_string(stream)
            # separator
            if len(key) == 0:
                break
            if version != 2 and key in res.V2_FIELDS:
                raise PSBTError("PSBTv2 field is not allowed in PSBTv0")
            res.read_value(stream, key)
        return res


class InputScope(PSBTScope):
    TX_CLS = Transaction
    TXOUT_CLS = TransactionOutput
    V2_FIELDS = (b"\x0e", b"\x0f", b"\x10", b"\x11", b"\x12")
    # PSBT_IN_PREVIOUS_TXID, PSBT_IN_OUTPUT_INDEX, PSBT_IN_SEQUENCE value sizes
    OUTPOINT_FIELD_SIZES = {b"\x0e": 32, b"\x0f": 4, b"\x10": 4}

    def __init__(
        self,
        unknown: dict[bytes, bytes] | None = None,
        vin=None,
        compress=CompressMode.KEEP_ALL,
    ):
        self.compress = compress
        self.txid = None  # type: bytes | None
        self.vout = None  # type: int | None
        self.sequence = None  # type: int | None
        # outpoint keys parsed so far; a vin argument doesn't count
        self._outpoint_keys = set()  # type: set[bytes]
        if vin is not None:
            self.txid = vin.txid
            self.vout = vin.vout
            self.sequence = vin.sequence
        self.unknown = {} if unknown is None else unknown
        self.non_witness_utxo = None  # type: Transaction | None
        self.witness_utxo = None  # type: TransactionOutput | None
        self._utxo = None  # type: TransactionOutput | None
        self._txhash = None  # type: bytes | None
        self._utxo_commitment = b""
        self._verified = False
        self.partial_sigs = OrderedDict()  # type: OrderedDict[ec.PublicKey, bytes]
        self.sighash_type = None  # type: int | None
        self.redeem_script = None  # type: Script | None
        self.witness_script = None  # type: Script | None
        self.bip32_derivations = (
            OrderedDict()
        )  # type: OrderedDict[ec.PublicKey, DerivationPath]

        # tuples of ([leaf_hashes], DerivationPath)
        self.taproot_bip32_derivations = (
            OrderedDict()
        )  # type: OrderedDict[ec.PublicKey, tuple[list[bytes], DerivationPath]]
        self.taproot_internal_key = None  # type: ec.PublicKey | None
        self.taproot_merkle_root = None  # type: bytes | None
        self.taproot_key_sig = None  # type: bytes | None
        # signatures by (key, leaf hash), and scripts with their leaf version
        # by control block
        self.taproot_sigs = (
            OrderedDict()
        )  # type: OrderedDict[tuple[ec.PublicKey, bytes], bytes]
        self.taproot_scripts = OrderedDict()  # type: OrderedDict[bytes, bytes]

        self.final_scriptsig = None  # type: Script | None
        self.final_scriptwitness = None  # type: Witness | None
        self.parse_unknowns()

    def clear_metadata(self, compress=CompressMode.CLEAR_ALL):
        """Removes metadata like derivations, utxos etc except final or partial sigs"""
        if compress == CompressMode.KEEP_ALL:
            return
        self.unknown = {}
        if compress == CompressMode.CLEAR_ALL:
            self.non_witness_utxo = None
            self.witness_utxo = None
            self.sighash_type = None
            self.redeem_script = None
            self.witness_script = None
        else:
            if self.witness_utxo is not None:
                self.non_witness_utxo = None
        self.bip32_derivations = OrderedDict()
        self.taproot_bip32_derivations = OrderedDict()
        self.taproot_internal_key = None
        self.taproot_merkle_root = None
        self.taproot_scripts = OrderedDict()

    def update(self, other):
        self._verified = False
        self.txid = other.txid or self.txid
        self.vout = other.vout if other.vout is not None else self.vout
        self.sequence = other.sequence if other.sequence is not None else self.sequence
        self.unknown.update(other.unknown)
        if (
            other.non_witness_utxo is not None
            or other._utxo is not None
            or other._txhash is not None
        ):
            # A selected output, its commitment, and its transaction hash are one proof.
            self.non_witness_utxo = other.non_witness_utxo
            self._utxo = other._utxo
            self._txhash = other._txhash
            self._utxo_commitment = other._utxo_commitment
        self.witness_utxo = other.witness_utxo or self.witness_utxo
        self.partial_sigs.update(other.partial_sigs)
        self.sighash_type = (
            other.sighash_type if other.sighash_type is not None else self.sighash_type
        )
        self.redeem_script = other.redeem_script or self.redeem_script
        self.witness_script = other.witness_script or self.witness_script
        self.bip32_derivations.update(other.bip32_derivations)
        self.taproot_bip32_derivations.update(other.taproot_bip32_derivations)
        if other.taproot_internal_key is not None:
            self.taproot_internal_key = other.taproot_internal_key
        self.taproot_merkle_root = other.taproot_merkle_root or self.taproot_merkle_root
        self.taproot_key_sig = other.taproot_key_sig or self.taproot_key_sig
        self.taproot_sigs.update(other.taproot_sigs)
        self.taproot_scripts.update(other.taproot_scripts)
        self.final_scriptsig = other.final_scriptsig or self.final_scriptsig
        self.final_scriptwitness = other.final_scriptwitness or self.final_scriptwitness

    @property
    def vin(self):
        # a sequence of 0 is valid; only a missing one defaults to final
        sequence = 0xFFFFFFFF if self.sequence is None else self.sequence
        return TransactionInput(self.txid, self.vout, sequence=sequence)

    @property
    def utxo(self):
        return (
            self._utxo
            or self.witness_utxo
            or (self._spent_output() if self.non_witness_utxo else None)
        )

    def _spent_output(self):
        """The output of non_witness_utxo that this input spends"""
        tx = self.non_witness_utxo
        # as Bitcoin Core's PSBTInput::GetUTXO(), check the index first
        if tx is None or self.vout is None or not 0 <= self.vout < len(tx.vout):
            raise PSBTError("Previous output index out of range")
        return tx.vout[self.vout]

    @property
    def script_pubkey(self):
        return self.utxo.script_pubkey if self.utxo else None

    @property
    def is_verified(self):
        """Check if prev txid was verified using non_witness_utxo. See `verify()`"""
        return self._verified

    @property
    def is_taproot(self):
        if self.utxo is None:
            raise PSBTError("Missing input UTXO")
        return self.utxo.script_pubkey.script_type() == "p2tr"

    def _has_signing_key(self, sec, pkh):
        """Candidate check only; signing_script still validates commitments."""
        sc = self.witness_script or self.redeem_script or self.utxo.script_pubkey
        return sec in sc.data or pkh in sc.data

    @property
    def signing_script(self):
        """Return the script only after checking its UTXO commitments."""
        if self.utxo is None:
            raise PSBTError("Missing input UTXO")
        committed = self.utxo.script_pubkey
        if self.redeem_script is not None:
            if script.p2sh(self.redeem_script) != committed:
                raise PSBTError("Redeem script does not match input UTXO")
            committed = self.redeem_script
        elif committed.script_type() == "p2sh":
            raise PSBTError("Missing redeem script")
        if self.witness_script is not None:
            if script.p2wsh(self.witness_script) != committed:
                raise PSBTError("Witness script does not match input UTXO")
            return self.witness_script
        if committed.script_type() == "p2wsh":
            raise PSBTError("Missing witness script")
        return committed

    def verify(self, ignore_missing=False):
        """Verifies the hash of previous transaction provided in non_witness_utxo.
        We must verify on a hardware wallet even on segwit transactions to avoid
        miner fee attack described here:
        https://blog.trezor.io/details-of-firmware-updates-for-trezor-one-version-1-9-1-and-trezor-model-t-version-2-3-1-1eba8f60f2dd
        For legacy txs we need to verify it to calculate fee.
        """
        self._verified = False
        if self._txhash:
            txid = bytes(reversed(self._txhash))
        elif self.non_witness_utxo:
            txid = self.non_witness_utxo.txid()
        else:
            txid = None
        if txid is not None:
            if self.txid == txid:
                if self.vout is None or self.vout < 0 or self.vout > 0xFFFFFFFF:
                    raise PSBTError("Invalid previous output index")
                if self._utxo is not None:
                    commitment = hashes.sha256(
                        self.vout.to_bytes(4, "little") + self._utxo.serialize()
                    )
                    if commitment != self._utxo_commitment:
                        raise PSBTError("Cached previous output does not match input")
                elif self.non_witness_utxo is None or self.vout >= len(
                    self.non_witness_utxo.vout
                ):
                    raise PSBTError("Previous output index out of range")
                previous_output = (
                    self._utxo if self._utxo is not None else self._spent_output()
                )
                if (
                    self.witness_utxo is not None
                    and self.witness_utxo.serialize() != previous_output.serialize()
                ):
                    raise PSBTError("Witness UTXO does not match previous transaction")
                self._verified = True
                return True
            else:
                raise PSBTError("Previous txid doesn't match non_witness_utxo txid")
        if not ignore_missing:
            raise PSBTError("Missing non_witness_utxo")
        return False

    def read_value(self, stream, k):
        # separator
        if len(k) == 0:
            return
        self._validate_key(k)
        # non witness utxo, can be parsed and verified without too much memory
        if k[0] == 0x00:
            if len(k) != 1:
                raise PSBTError("Invalid non-witness utxo key")
            # compressed, only its output and hash are kept
            elif self.non_witness_utxo is not None or self._txhash is not None:
                raise PSBTError("Duplicated utxo value")
            else:
                length = compact.read_size(stream)
                value_stream = _BoundedReader(stream, length)
                # we verified and saved utxo
                if self.compress and self.txid and self.vout is not None:
                    txout, txhash = self.TX_CLS.read_vout(value_stream, self.vout)
                    value_stream.finish()
                    self._txhash = txhash
                    self._utxo = txout
                    self._utxo_commitment = hashes.sha256(
                        self.vout.to_bytes(4, "little") + txout.serialize()
                    )
                else:
                    tx = self.TX_CLS.read_from(value_stream)
                    value_stream.finish()
                    self.non_witness_utxo = tx
            return

        v = read_string(stream)

        # witness utxo
        if k[0] == 0x01:
            if len(k) != 1:
                raise PSBTError("Invalid witness utxo key")
            elif self.witness_utxo is not None:
                raise PSBTError("Duplicated utxo value")
            else:
                self.witness_utxo = self.TXOUT_CLS.parse(v)
        # partial signature
        elif k[0] == 0x02:
            # we don't need this key for signing
            if self.compress:
                return
            pub = ec.PublicKey.parse(k[1:])
            if pub in self.partial_sigs:
                raise PSBTError("Duplicated partial sig")
            else:
                _check_partial_sig(v)
                self.partial_sigs[pub] = v
        # hash type
        elif k[0] == 0x03:
            if len(k) != 1:
                raise PSBTError("Invalid sighash type key")
            elif self.sighash_type is None:
                if len(v) != 4:
                    raise PSBTError("Sighash type should be 4 bytes long")
                self.sighash_type = int.from_bytes(v, "little")
            else:
                raise PSBTError("Duplicated sighash type")
        # redeem script
        elif k[0] == 0x04:
            if len(k) != 1:
                raise PSBTError("Invalid redeem script key")
            elif self.redeem_script is None:
                self.redeem_script = Script(v)
            else:
                raise PSBTError("Duplicated redeem script")
        # witness script
        elif k[0] == 0x05:
            if len(k) != 1:
                raise PSBTError("Invalid witness script key")
            elif self.witness_script is None:
                self.witness_script = Script(v)
            else:
                raise PSBTError("Duplicated witness script")

        # PSBT_IN_BIP32_DERIVATION
        elif k[0] == 0x06:
            pub = ec.PublicKey.parse(k[1:])
            if pub in self.bip32_derivations:
                raise PSBTError("Duplicated derivation path")
            else:
                self.bip32_derivations[pub] = DerivationPath.parse(v)

        # final scriptsig
        elif k[0] == 0x07:
            # we don't need this key for signing
            if self.compress:
                return
            if len(k) != 1:
                raise PSBTError("Invalid final scriptsig key")
            elif self.final_scriptsig is None:
                self.final_scriptsig = Script(v)
            else:
                raise PSBTError("Duplicated final scriptsig")
        # final script witness
        elif k[0] == 0x08:
            # we don't need this key for signing
            if self.compress:
                return
            if len(k) != 1:
                raise PSBTError("Invalid final scriptwitness key")
            elif self.final_scriptwitness is None:
                self.final_scriptwitness = Witness.parse(v)
            else:
                raise PSBTError("Duplicated final scriptwitness")

        # PSBTv2 outpoint and sequence: exactly one value per key, fixed size.
        # A second value could otherwise differ from the one signatures use.
        elif k in self.OUTPOINT_FIELD_SIZES:
            if k in self._outpoint_keys:
                raise PSBTError("Duplicated previous outpoint field")
            if len(v) != self.OUTPOINT_FIELD_SIZES[k]:
                raise PSBTError("Invalid previous outpoint field length")
            self._outpoint_keys.add(k)
            if k == b"\x0e":
                self.txid = bytes(reversed(v))
            elif k == b"\x0f":
                self.vout = int.from_bytes(v, "little")
            else:
                self.sequence = int.from_bytes(v, "little")

        # PSBT_IN_TAP_KEY_SIG
        elif k[0] == 0x13:
            # read the taproot key sig
            if len(k) != 1:
                raise PSBTError("Invalid taproot key signature key")
            if self.taproot_key_sig is not None:
                raise PSBTError("Duplicated taproot key signature")
            _check_taproot_sig(v)
            self.taproot_key_sig = v

        # PSBT_IN_TAP_SCRIPT_SIG
        elif k[0] == 0x14:
            if len(k) != 65:
                raise PSBTError("Invalid key length")
            pub = ec.PublicKey.from_xonly(k[1:33])
            leaf = k[33:]
            if (pub, leaf) in self.taproot_sigs:
                raise PSBTError("Duplicated taproot sig")
            _check_taproot_sig(v)
            self.taproot_sigs[(pub, leaf)] = v

        # PSBT_IN_TAP_LEAF_SCRIPT
        elif k[0] == 0x15:
            control_block = k[1:]
            # BIP341: 33 + 32m bytes for a Merkle path of m <= 128 hashes
            size = len(control_block)
            if size < 33 or size > 33 + 32 * 128 or (size - 33) % 32:
                raise PSBTError("Invalid taproot control block length")
            # the script is followed by its leaf version
            if len(v) == 0:
                raise PSBTError("Missing taproot leaf version")
            if control_block in self.taproot_scripts:
                raise PSBTError("Duplicated taproot script")
            self.taproot_scripts[control_block] = v

        # PSBT_IN_TAP_BIP32_DERIVATION
        elif k[0] == 0x16:
            pub = ec.PublicKey.from_xonly(k[1:])
            if pub in self.taproot_bip32_derivations:
                raise PSBTError("Duplicated taproot derivation path")
            self.taproot_bip32_derivations[pub] = _read_tap_derivation(v)

        # PSBT_IN_TAP_INTERNAL_KEY
        elif k[0] == 0x17:
            if len(k) != 1:
                raise PSBTError("Invalid taproot internal key key")
            if self.taproot_internal_key is not None:
                raise PSBTError("Duplicated taproot internal key")
            self.taproot_internal_key = ec.PublicKey.from_xonly(v)

        # PSBT_IN_TAP_MERKLE_ROOT
        elif k[0] == 0x18:
            if len(k) != 1:
                raise PSBTError("Invalid taproot merkle root key")
            if self.taproot_merkle_root is not None:
                raise PSBTError("Duplicated taproot merkle root")
            if len(v) != 32:
                raise PSBTError("Invalid taproot merkle root length")
            self.taproot_merkle_root = v

        else:
            # BIP370 required locktimes are kept as unknown fields
            if k == b"\x11" or k == b"\x12":
                _check_required_locktime(k, v)
            if k in self.unknown:
                raise PSBTError("Duplicated key")
            self.unknown[k] = v

    def write_to(self, stream, skip_separator=False, version=None, **kwargs) -> int:
        r = 0
        if self.non_witness_utxo is not None:
            r += stream.write(b"\x01\x00")
            r += ser_string(stream, self.non_witness_utxo.serialize())
        if self.witness_utxo is not None:
            r += stream.write(b"\x01\x01")
            r += ser_string(stream, self.witness_utxo.serialize())
        for pub in self.partial_sigs:
            r += ser_string(stream, b"\x02" + pub.serialize())
            r += ser_string(stream, self.partial_sigs[pub])
        if self.sighash_type is not None:
            r += stream.write(b"\x01\x03")
            r += ser_string(stream, self.sighash_type.to_bytes(4, "little"))
        if self.redeem_script is not None:
            r += stream.write(b"\x01\x04")
            r += self.redeem_script.write_to(stream)  # script serialization has length
        if self.witness_script is not None:
            r += stream.write(b"\x01\x05")
            r += self.witness_script.write_to(stream)  # script serialization has length
        for pub in self.bip32_derivations:
            r += ser_string(stream, b"\x06" + pub.serialize())
            r += ser_string(stream, self.bip32_derivations[pub].serialize())
        if self.final_scriptsig is not None:
            r += stream.write(b"\x01\x07")
            r += self.final_scriptsig.write_to(stream)
        if self.final_scriptwitness is not None:
            r += stream.write(b"\x01\x08")
            r += ser_string(stream, self.final_scriptwitness.serialize())

        if version == 2:
            if self.txid is not None:
                r += ser_string(stream, b"\x0e")
                r += ser_string(stream, bytes(reversed(self.txid)))
            if self.vout is not None:
                r += ser_string(stream, b"\x0f")
                r += ser_string(stream, self.vout.to_bytes(4, "little"))
            if self.sequence is not None:
                r += ser_string(stream, b"\x10")
                r += ser_string(stream, self.sequence.to_bytes(4, "little"))

        # PSBT_IN_TAP_KEY_SIG
        if self.taproot_key_sig is not None:
            r += ser_string(stream, b"\x13")
            r += ser_string(stream, self.taproot_key_sig)

        # PSBT_IN_TAP_SCRIPT_SIG
        for pub, leaf in self.taproot_sigs:
            r += ser_string(stream, b"\x14" + pub.xonly() + leaf)
            r += ser_string(stream, self.taproot_sigs[(pub, leaf)])

        # PSBT_IN_TAP_LEAF_SCRIPT
        for control_block in self.taproot_scripts:
            r += ser_string(stream, b"\x15" + control_block)
            r += ser_string(stream, self.taproot_scripts[control_block])

        # PSBT_IN_TAP_BIP32_DERIVATION
        for pub in self.taproot_bip32_derivations:
            r += ser_string(stream, b"\x16" + pub.xonly())
            leaf_hashes, derivation = self.taproot_bip32_derivations[pub]
            r += ser_string(
                stream,
                compact.to_bytes(len(leaf_hashes))
                + b"".join(leaf_hashes)
                + derivation.serialize(),
            )

        # PSBT_IN_TAP_INTERNAL_KEY
        if self.taproot_internal_key is not None:
            r += ser_string(stream, b"\x17")
            r += ser_string(stream, self.taproot_internal_key.xonly())

        # PSBT_IN_TAP_MERKLE_ROOT
        if self.taproot_merkle_root is not None:
            r += ser_string(stream, b"\x18")
            r += ser_string(stream, self.taproot_merkle_root)

        # unknown
        for key in self.unknown:
            r += ser_string(stream, key)
            r += ser_string(stream, self.unknown[key])
        # separator
        if not skip_separator:
            r += stream.write(b"\x00")
        return r


class OutputScope(PSBTScope):
    V2_FIELDS = (b"\x03", b"\x04")

    def __init__(
        self,
        unknown: dict[bytes, bytes] | None = None,
        vout=None,
        compress=CompressMode.KEEP_ALL,
    ):
        self.compress = compress
        self.value = None  # type: int | None
        self.script_pubkey = None  # type: Script | None
        # amount and script keys parsed so far; a vout argument doesn't count
        self._v2_keys = set()  # type: set[bytes]
        if vout is not None:
            self.value = vout.value
            self.script_pubkey = vout.script_pubkey
        self.unknown = {} if unknown is None else unknown
        self.redeem_script = None  # type: Script | None
        self.witness_script = None  # type: Script | None
        self.bip32_derivations = (
            OrderedDict()
        )  # type: OrderedDict[ec.PublicKey, DerivationPath]
        self.taproot_bip32_derivations = (
            OrderedDict()
        )  # type: OrderedDict[ec.PublicKey, tuple[list[bytes], DerivationPath]]
        self.taproot_internal_key = None  # type: ec.PublicKey | None
        self.parse_unknowns()

    def clear_metadata(self, compress=CompressMode.CLEAR_ALL):
        """Removes metadata like derivations, utxos etc except final or partial sigs"""
        if compress == CompressMode.KEEP_ALL:
            return
        self.unknown = {}
        self.redeem_script = None
        self.witness_script = None
        self.bip32_derivations = OrderedDict()
        self.taproot_bip32_derivations = OrderedDict()
        self.taproot_internal_key = None

    def update(self, other):
        self.value = other.value if other.value is not None else self.value
        self.script_pubkey = other.script_pubkey or self.script_pubkey
        self.unknown.update(other.unknown)
        self.redeem_script = other.redeem_script or self.redeem_script
        self.witness_script = other.witness_script or self.witness_script
        self.bip32_derivations.update(other.bip32_derivations)
        self.taproot_bip32_derivations.update(other.taproot_bip32_derivations)
        if other.taproot_internal_key is not None:
            self.taproot_internal_key = other.taproot_internal_key

    @property
    def vout(self):
        return TransactionOutput(self.value, self.script_pubkey)

    def read_value(self, stream, k):
        # separator
        if len(k) == 0:
            return
        self._validate_key(k)

        v = read_string(stream)

        # redeem script
        if k[0] == 0x00:
            if len(k) != 1:
                raise PSBTError("Invalid redeem script key")
            elif self.redeem_script is None:
                self.redeem_script = Script(v)
            else:
                raise PSBTError("Duplicated redeem script")
        # witness script
        elif k[0] == 0x01:
            if len(k) != 1:
                raise PSBTError("Invalid witness script key")
            elif self.witness_script is None:
                self.witness_script = Script(v)
            else:
                raise PSBTError("Duplicated witness script")
        # bip32 derivation
        elif k[0] == 0x02:
            pub = ec.PublicKey.parse(k[1:])
            if pub in self.bip32_derivations:
                raise PSBTError("Duplicated derivation path")
            else:
                self.bip32_derivations[pub] = DerivationPath.parse(v)

        # PSBTv2 amount and script: one value each, as PSBTView reads them
        elif k == b"\x03" or k == b"\x04":
            if k in self._v2_keys:
                raise PSBTError("Duplicated output amount or script")
            if k == b"\x04":
                self.script_pubkey = Script(v)
            elif len(v) != 8:
                raise PSBTError("Invalid output amount length")
            else:
                self.value = int.from_bytes(v, "little")
            self._v2_keys.add(k)

        # PSBT_OUT_TAP_INTERNAL_KEY
        elif k[0] == 0x05:
            if len(k) != 1:
                raise PSBTError("Invalid taproot internal key key")
            if self.taproot_internal_key is not None:
                raise PSBTError("Duplicated taproot internal key")
            self.taproot_internal_key = ec.PublicKey.from_xonly(v)

        # PSBT_OUT_TAP_BIP32_DERIVATION
        elif k[0] == 0x07:
            pub = ec.PublicKey.from_xonly(k[1:])
            if pub in self.taproot_bip32_derivations:
                raise PSBTError("Duplicated taproot derivation path")
            self.taproot_bip32_derivations[pub] = _read_tap_derivation(v)

        else:
            if k in self.unknown:
                raise PSBTError("Duplicated key")
            self.unknown[k] = v

    def write_to(self, stream, skip_separator=False, version=None, **kwargs) -> int:
        r = 0
        if self.redeem_script is not None:
            r += stream.write(b"\x01\x00")
            r += self.redeem_script.write_to(stream)  # script serialization has length
        if self.witness_script is not None:
            r += stream.write(b"\x01\x01")
            r += self.witness_script.write_to(stream)  # script serialization has length
        for pub in self.bip32_derivations:
            r += ser_string(stream, b"\x02" + pub.serialize())
            r += ser_string(stream, self.bip32_derivations[pub].serialize())

        if version == 2:
            if self.value is not None:
                r += ser_string(stream, b"\x03")
                r += ser_string(stream, self.value.to_bytes(8, "little"))
            if self.script_pubkey is not None:
                r += ser_string(stream, b"\x04")
                r += self.script_pubkey.write_to(stream)

        # PSBT_OUT_TAP_INTERNAL_KEY
        if self.taproot_internal_key is not None:
            r += ser_string(stream, b"\x05")
            r += ser_string(stream, self.taproot_internal_key.xonly())

        # PSBT_OUT_TAP_BIP32_DERIVATION
        for pub in self.taproot_bip32_derivations:
            r += ser_string(stream, b"\x07" + pub.xonly())
            leaf_hashes, derivation = self.taproot_bip32_derivations[pub]
            r += ser_string(
                stream,
                compact.to_bytes(len(leaf_hashes))
                + b"".join(leaf_hashes)
                + derivation.serialize(),
            )

        # unknown
        for key in self.unknown:
            r += ser_string(stream, key)
            r += ser_string(stream, self.unknown[key])
        # separator
        if not skip_separator:
            r += stream.write(b"\x00")
        return r


class PSBT(EmbitBase):
    MAGIC = b"psbt\xff"
    # for subclasses
    PSBTIN_CLS = InputScope
    PSBTOUT_CLS = OutputScope
    TX_CLS = Transaction
    # Accept witness-only UTXOs when every signature commits to all amounts
    _WITNESS_ONLY_TAPROOT = True
    # Every PSBTv2 output must have PSBT_OUT_AMOUNT and PSBT_OUT_SCRIPT
    _V2_OUTPUT_FIELDS_REQUIRED = True

    def __init__(self, tx=None, unknown=None, version=None):
        self.version = version  # None for v0
        self.inputs = []
        self.outputs = []
        self.tx_version = None
        self.locktime = None

        if tx is not None:
            self.parse_tx(tx)

        self.unknown = {} if unknown is None else unknown
        self.xpubs = OrderedDict()
        self.parse_unknowns()

    def parse_tx(self, tx):
        self.tx_version = tx.version
        self.locktime = tx.locktime
        self.inputs = [self.PSBTIN_CLS(vin=vin) for vin in tx.vin]
        self.outputs = [self.PSBTOUT_CLS(vout=vout) for vout in tx.vout]

    @property
    def tx(self):
        return self.TX_CLS(
            version=2 if self.tx_version is None else self.tx_version,
            locktime=self.locktime or 0,
            vin=[inp.vin for inp in self.inputs],
            vout=[out.vout for out in self.outputs],
        )

    def sighash_segwit(self, *args, **kwargs):
        return self.tx.sighash_segwit(*args, **kwargs)

    def sighash_legacy(self, *args, **kwargs):
        return self.tx.sighash_legacy(*args, **kwargs)

    def sighash_taproot(self, *args, **kwargs):
        return self.tx.sighash_taproot(*args, **kwargs)

    @property
    def is_verified(self):
        return all([inp.is_verified for inp in self.inputs])

    def verify(self, ignore_missing=False):
        for inp in self.inputs:
            inp.verify(ignore_missing)
        return self.is_verified

    def utxo(self, i):
        if self.inputs[i].is_verified:
            return self.inputs[i].utxo
        if not (self.inputs[i].witness_utxo or self.inputs[i].non_witness_utxo):
            raise PSBTError("Missing previous utxo on input %d" % i)
        return self.inputs[i].witness_utxo or self.inputs[i]._spent_output()

    def _verify_utxos(self, sighash=None):
        """Check input UTXOs before fee approval or signing.

        Every previous transaction that is present must verify. Missing ones are
        accepted only when every input is P2TR and no signature uses
        ANYONECANPAY: those signatures commit to all input amounts, so a false
        amount invalidates them instead of changing the fee.
        """
        self.verify(ignore_missing=self._WITNESS_ONLY_TAPROOT)
        if all(inp.is_verified for inp in self.inputs):
            return
        if not all(_commits_to_all_amounts(inp, sighash) for inp in self.inputs):
            raise PSBTError("Missing non_witness_utxo")

    def fee(self, verify_utxos: bool = True):
        """Calculate the fee after checking every input's UTXO.

        Previous transactions must be present and match, except when every
        input is P2TR and none uses ANYONECANPAY. Then the fee is not verified
        but binding: any Taproot signature over a false amount is invalid.
        verify_utxos=False is an unchecked compatibility path, not fee approval.
        """
        _validate_verify_utxos(verify_utxos)
        if verify_utxos:
            self._verify_utxos()
        fee = sum([self.utxo(i).value for i in range(len(self.inputs))])
        fee -= sum([out.value for out in self.tx.vout])
        return fee

    def write_to(self, stream) -> int:
        # magic bytes
        r = stream.write(self.MAGIC)  # type: int
        if self.version != 2:
            # unsigned tx flag
            r += stream.write(b"\x01\x00")
            # write serialized tx
            tx = self.tx.serialize()
            r += ser_string(stream, tx)
        # xpubs
        for xpub in self.xpubs:
            r += ser_string(stream, b"\x01" + xpub.serialize())
            r += ser_string(stream, self.xpubs[xpub].serialize())

        if self.version == 2:
            tx_version = 2 if self.tx_version is None else self.tx_version
            r += ser_string(stream, b"\x02")
            r += ser_string(stream, tx_version.to_bytes(4, "little"))
            if self.locktime is not None:
                r += ser_string(stream, b"\x03")
                r += ser_string(stream, self.locktime.to_bytes(4, "little"))
            r += ser_string(stream, b"\x04")
            r += ser_string(stream, compact.to_bytes(len(self.inputs)))
            r += ser_string(stream, b"\x05")
            r += ser_string(stream, compact.to_bytes(len(self.outputs)))
            r += ser_string(stream, b"\xfb")
            r += ser_string(stream, self.version.to_bytes(4, "little"))
        # unknown
        for key in self.unknown:
            r += ser_string(stream, key)
            r += ser_string(stream, self.unknown[key])
        # separator
        r += stream.write(b"\x00")
        # inputs
        for inp in self.inputs:
            r += inp.write_to(stream, version=self.version)
        # outputs
        for out in self.outputs:
            r += out.write_to(stream, version=self.version)
        return r

    @classmethod
    def from_base64(cls, b64, compress=CompressMode.KEEP_ALL):
        raw = a2b_base64(b64)
        return cls.parse(raw, compress=compress)

    def to_base64(self):
        return b2a_base64(self.serialize()).strip().decode()

    def to_string(self, encoding="base64"):
        if encoding == "base64":
            return self.to_base64()
        else:
            return hexlify(self.serialize()).decode()

    @classmethod
    def from_string(cls, s, compress=CompressMode.KEEP_ALL):
        if s.startswith(hexlify(cls.MAGIC).decode()):
            return cls.parse(unhexlify(s), compress=compress)
        else:
            return cls.from_base64(s, compress=compress)

    @classmethod
    def _parse_global_tx(cls, value):
        """Parse PSBT_GLOBAL_UNSIGNED_TX.

        BIP174 serializes it without witnesses, so a zero input count is
        not the segwit marker, as Transaction.parse() would take it.
        """
        stream = BytesIO(value)
        version = int.from_bytes(_read_exact(stream, 4), "little")
        vin = []
        for _ in range(compact.read_size(stream)):
            vin.append(TransactionInput.read_from(stream))
        vout = []
        for _ in range(compact.read_size(stream)):
            vout.append(TransactionOutput.read_from(stream))
        locktime = int.from_bytes(_read_exact(stream, 4), "little")
        if stream.read(1):
            raise PSBTError("Unexpected data after the global transaction")
        return cls.TX_CLS(version=version, vin=vin, vout=vout, locktime=locktime)

    @classmethod
    def read_from(cls, stream, compress=CompressMode.KEEP_ALL):
        """
        Compress flag allows to load and verify non_witness_utxo
        without storing them in memory and save the utxo internally for signing.
        This helps against out-of-memory errors.
        """
        tx = None
        unknown = {}
        version = None
        # check magic
        if stream.read(len(cls.MAGIC)) != cls.MAGIC:
            raise PSBTError("Invalid PSBT magic")
        while True:
            key = read_string(stream)
            # separator
            if len(key) == 0:
                break
            _validate_global_key(key)
            value = read_string(stream)
            # tx
            if key == b"\x00":
                if tx is None:
                    tx = cls._parse_global_tx(value)
                    # BIP-174: the global transaction must be unsigned
                    for inp in tx.vin:
                        if len(inp.script_sig.data) > 0:
                            raise PSBTError(
                                "Global transaction input has a non-empty scriptSig"
                            )
                else:
                    raise PSBTError(
                        "Failed to parse PSBT - duplicated transaction field"
                    )
            elif key == b"\xfb":
                if version is not None:
                    raise PSBTError("Duplicated global version")
                if len(value) != 4:
                    raise PSBTError("Global version must be 4 bytes")
                version = int.from_bytes(value, "little")
                if version not in [0, 2]:
                    raise PSBTError("Unsupported PSBT version %d" % version)
            else:
                if key in unknown:
                    raise PSBTError("Duplicated key")
                unknown[key] = value

        _validate_global_fields(version, tx is not None, unknown)
        if tx is None:
            # PSBTv2 counts are only declared: scopes are created as they are
            # read, so a large count fails at the end of the stream instead
            # of allocating a scope per declared input or output first
            num_inputs = compact.from_bytes(unknown.pop(b"\x04"))
            num_outputs = compact.from_bytes(unknown.pop(b"\x05"))
        psbt = cls(tx, unknown, version=version)
        if tx is None:
            vin, vout = cls.PSBTIN_CLS().vin, cls.PSBTOUT_CLS().vout
            for _ in range(num_inputs):
                psbt.inputs.append(
                    cls.PSBTIN_CLS.read_from(
                        stream, compress=compress, vin=vin, version=version
                    )
                )
            for _ in range(num_outputs):
                psbt.outputs.append(
                    cls.PSBTOUT_CLS.read_from(
                        stream, compress=compress, vout=vout, version=version
                    )
                )
            cls._check_v2_scopes(psbt)
            return psbt
        # input scopes
        for i, vin in enumerate(psbt.tx.vin):
            psbt.inputs[i] = cls.PSBTIN_CLS.read_from(
                stream, compress=compress, vin=vin, version=version
            )
        # output scopes
        for i, vout in enumerate(psbt.tx.vout):
            psbt.outputs[i] = cls.PSBTOUT_CLS.read_from(
                stream, compress=compress, vout=vout, version=version
            )
        return psbt

    @classmethod
    def _check_v2_scopes(cls, psbt):
        """BIP370: inputs need their outpoint, outputs their amount and script."""
        for i, inp in enumerate(psbt.inputs):
            if inp.txid is None or inp.vout is None:
                raise PSBTError("Missing previous outpoint in input %d" % i)
        if not cls._V2_OUTPUT_FIELDS_REQUIRED:
            return
        for i, out in enumerate(psbt.outputs):
            if out.value is None or out.script_pubkey is None:
                raise PSBTError("Missing amount or script in output %d" % i)

    def parse_unknowns(self):
        for k in list(self.unknown):
            # xpub field
            if k[0] == 0x01:
                xpub = bip32.HDKey.parse(k[1:])
                self.xpubs[xpub] = DerivationPath.parse(self.unknown.pop(k))
            elif k == b"\x02":
                self.tx_version = int.from_bytes(self.unknown.pop(k), "little")
            elif k == b"\x03":
                self.locktime = int.from_bytes(self.unknown.pop(k), "little")
            elif k == b"\x04":
                if len(self.inputs) > 0:
                    raise PSBTError("Inputs already initialized")
                self.inputs = [
                    self.PSBTIN_CLS()
                    for _ in range(compact.from_bytes(self.unknown.pop(k)))
                ]
            elif k == b"\x05":
                if len(self.outputs) > 0:
                    raise PSBTError("Outputs already initialized")
                self.outputs = [
                    self.PSBTOUT_CLS()
                    for _ in range(compact.from_bytes(self.unknown.pop(k)))
                ]

    def sighash(self, i, sighash=SIGHASH.ALL, **kwargs):
        inp = self.inputs[i]

        if inp.is_taproot:
            values = [inp.utxo.value for inp in self.inputs]
            scripts = [inp.utxo.script_pubkey for inp in self.inputs]
            return self.sighash_taproot(
                i,
                script_pubkeys=scripts,
                values=values,
                sighash=sighash,
                **kwargs,
            )

        value = inp.utxo.value
        sc = inp.signing_script

        # detect if it is a segwit input
        is_segwit = (
            inp.witness_script
            or inp.utxo.script_pubkey.script_type() in {"p2wpkh", "p2wsh"}
            or (
                inp.redeem_script
                and inp.redeem_script.script_type() in {"p2wpkh", "p2wsh"}
            )
        )
        # convert to p2pkh according to bip143
        if sc.script_type() == "p2wpkh":
            sc = script.p2pkh_from_p2wpkh(sc)

        if is_segwit:
            h = self.sighash_segwit(i, sc, value, sighash=sighash)
        else:
            h = self.sighash_legacy(i, sc, sighash=sighash)
        return h

    def sign_input_with_tapkey(
        self,
        key: ec.PrivateKey,
        input_index: int,
        inp=None,
        sighash=SIGHASH.DEFAULT,
        verify_utxos: bool = True,
    ) -> int:
        """Sign a taproot input after checking every input's UTXO, as in fee()."""
        _validate_verify_utxos(verify_utxos)
        # get input ourselves if not provided
        inp = inp or self.inputs[input_index]
        if verify_utxos:
            self._verify_utxos(sighash)
            if inp is not self.inputs[input_index]:
                inp.verify(ignore_missing=True)
                original = self.inputs[input_index]
                if (
                    inp.vin.serialize() != original.vin.serialize()
                    or inp.utxo.serialize() != original.utxo.serialize()
                ):
                    raise PSBTError("Input scope does not match transaction")
        if not inp.is_taproot:
            return 0
        # check if key is internal key
        pk = key.taproot_tweak(inp.taproot_merkle_root or b"")
        if pk.xonly() in inp.utxo.script_pubkey.data:
            h = self.sighash(
                input_index,
                sighash=sighash,
            )
            sig = pk.schnorr_sign(h)
            sigdata = sig.serialize()
            if sighash != SIGHASH.DEFAULT:
                sigdata += bytes([sighash])
            inp.taproot_key_sig = sigdata
            inp.final_scriptwitness = Witness([sigdata])
            # no need to sign anything else
            return 1
        counter = 0
        # negate if necessary
        pub = ec.PublicKey.from_xonly(key.xonly())
        # iterate over leafs and sign
        for sc in inp.taproot_scripts.values():
            if pub.xonly() not in sc:
                continue
            leaf_version = sc[-1]
            script = Script(sc[:-1])
            h = self.sighash(
                input_index,
                sighash=sighash,
                ext_flag=1,
                script=script,
                leaf_version=leaf_version,
            )
            sig = key.schnorr_sign(h)
            leaf = hashes.tagged_hash(
                "TapLeaf", bytes([leaf_version]) + script.serialize()
            )
            sigdata = sig.serialize()
            # append sighash if necessary
            if sighash != SIGHASH.DEFAULT:
                sigdata += bytes([sighash])
            inp.taproot_sigs[(pub, leaf)] = sigdata
            counter += 1
        return counter

    def sign_with(
        self, root, sighash=SIGHASH.DEFAULT, verify_utxos: bool = True
    ) -> int:
        """
        Signs psbt with root key (HDKey or similar).
        Returns number of signatures added to PSBT.
        Sighash kwarg is set to SIGHASH.DEFAULT,
        for segwit and legacy it's replaced to SIGHASH.ALL
        so if PSBT is asking to sign with a different sighash this function won't sign.
        If you want to sign with sighashes provided in the PSBT - set sighash=None.
        All input UTXOs are checked before signing, as in fee(). verify_utxos=False
        explicitly permits unchecked metadata and must not be used for offline
        fee approval.
        """
        _validate_verify_utxos(verify_utxos)
        if verify_utxos:
            self._verify_utxos(sighash)
        counter = 0  # sigs counter
        # check if it's a descriptor, and sign with all private keys in this descriptor
        if hasattr(root, "keys"):
            for k in root.keys:
                if hasattr(k, "is_private") and k.is_private:
                    counter += self.sign_with(k, sighash, verify_utxos=False)
            return counter

        # if WIF - fingerprint is None
        fingerprint = None
        # if descriptor key
        if hasattr(root, "origin"):
            if not root.is_private:  # pubkey can't sign
                return 0
            if root.is_extended:  # use fingerprint only for HDKey
                fingerprint = root.fingerprint
            else:
                root = root.key  # WIF key
        # if HDKey
        if not fingerprint and hasattr(root, "my_fingerprint"):
            fingerprint = root.my_fingerprint

        rootpub = root.get_public_key()
        sec = rootpub.sec()
        pkh = hashes.hash160(sec)

        counter = 0
        for i, inp in enumerate(self.inputs):
            # SIGHASH.DEFAULT is only for taproot, fallback
            # to SIGHASH.ALL for other inputs
            required_sighash = sighash
            if not inp.is_taproot and required_sighash == SIGHASH.DEFAULT:
                required_sighash = SIGHASH.ALL

            # check which sighash to use
            inp_sighash = inp.sighash_type
            if inp_sighash is None:
                inp_sighash = required_sighash or SIGHASH.DEFAULT
            if not inp.is_taproot and inp_sighash == SIGHASH.DEFAULT:
                inp_sighash = SIGHASH.ALL

            # if input sighash is set and is different from required sighash
            # we don't sign this input
            # except DEFAULT is functionally the same as ALL
            if required_sighash is not None and inp_sighash != required_sighash:
                if inp_sighash not in {
                    SIGHASH.DEFAULT,
                    SIGHASH.ALL,
                } or required_sighash not in {SIGHASH.DEFAULT, SIGHASH.ALL}:
                    continue

            # get all possible derivations with matching fingerprint
            bip32_derivations = OrderedDict()  # OrderedDict to keep order
            if fingerprint:
                # if taproot derivations are present add them
                for pub in inp.taproot_bip32_derivations:
                    _leafs, derivation = inp.taproot_bip32_derivations[pub]
                    if derivation.fingerprint == fingerprint:
                        # Add only if not already present
                        if (pub, derivation) not in bip32_derivations:
                            bip32_derivations[(pub, derivation)] = True

                # segwit and legacy derivations
                for pub in inp.bip32_derivations:
                    derivation = inp.bip32_derivations[pub]
                    if derivation.fingerprint == fingerprint:
                        if (pub, derivation) not in bip32_derivations:
                            bip32_derivations[(pub, derivation)] = True

            # get derived keys for signing
            derived_keypairs = OrderedDict()  # (prv, pub)
            for pub, derivation in bip32_derivations:
                der = derivation.derivation
                # descriptor key has origin derivation that we take into account
                if hasattr(root, "origin"):
                    if root.origin:
                        if root.origin.derivation != der[: len(root.origin.derivation)]:
                            # derivation doesn't match - go to next input
                            continue
                        der = der[len(root.origin.derivation) :]
                    hdkey = root.key.derive(der)
                else:
                    hdkey = root.derive(der)

                if (
                    hdkey.xonly() != pub.xonly()
                    if inp.is_taproot
                    else (
                        hdkey.get_public_key().sec(compressed=True)
                        != pub.sec(compressed=True)
                    )
                ):
                    raise PSBTError("Derivation path doesn't look right")
                # Insert into derived_keypairs if not present
                if (hdkey.key, pub) not in derived_keypairs:
                    derived_keypairs[(hdkey.key, pub)] = True

            # sign with taproot key
            if inp.is_taproot:
                # try to sign with individual private key (WIF)
                # or with root without derivations
                counter += self.sign_input_with_tapkey(
                    root,
                    i,
                    inp,
                    sighash=inp_sighash,
                    verify_utxos=False,
                )
                # sign with all derived keys
                for prv, _pub in derived_keypairs:
                    counter += self.sign_input_with_tapkey(
                        prv,
                        i,
                        inp,
                        sighash=inp_sighash,
                        verify_utxos=False,
                    )
                continue

            if not derived_keypairs and not inp._has_signing_key(sec, pkh):
                continue

            # hash can be reused
            h = self.sighash(i, sighash=inp_sighash)
            sc = inp.signing_script

            # check if root itself is included in the script
            root_signed = False
            if sec in sc.data or pkh in sc.data:
                # a descriptor key has no sign(): use its private key
                signer = root.private_key if hasattr(root, "origin") else root
                sig = signer.sign(h)
                # sig plus sighash flag
                inp.partial_sigs[rootpub] = sig.serialize() + bytes([inp_sighash])
                counter += 1
                root_signed = True

            for prv, pub in derived_keypairs:
                # the root's own key, also listed in the derivations: signed above
                if root_signed and pub == rootpub:
                    continue
                if (
                    pub.sec() not in sc.data
                    and hashes.hash160(pub.sec()) not in sc.data
                ):
                    continue
                sig = prv.sign(h)
                # sig plus sighash flag
                inp.partial_sigs[pub] = sig.serialize() + bytes([inp_sighash])
                counter += 1
        return counter
