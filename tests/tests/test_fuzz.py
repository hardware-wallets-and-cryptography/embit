"""Deterministic mutation fuzzing of the parsers that read host-supplied data.

Each target mutates a corpus of valid inputs (test fixtures and official
vectors) with a seeded stdlib PRNG and checks every mutant against embit's
error contract for untrusted input:

1. Errors: parsing returns or raises EmbitError or ValueError, nothing else.
2. Results: a value that parses is usable. Transaction, Script, Witness and
   HDKey serialize back to the same bytes; PSBT and PSET serialization is
   idempotent after one round trip; PSBTView agrees with PSBT.
3. Time: no single input takes more than MAX_SECONDS.

Failures are grouped by target, kind and the innermost embit frame. Each
group reports its count and its shortest input.

EMBIT_FUZZ_ITERS sets the number of mutants per target (default: the CI run).
EMBIT_FUZZ_SEED selects another deterministic run for local exploration.
"""

import os
import random
import time
import traceback
import zlib
from binascii import a2b_base64, b2a_base64, hexlify, unhexlify
from io import BytesIO
from unittest import TestCase

from embit import base58, bech32, bip39, compact, ec
from embit.base import EmbitError
from embit.bip32 import HDKey
from embit.descriptor import Descriptor
from embit.descriptor.checksum import add_checksum
from embit.liquid.pset import PSET
from embit.liquid.psetview import PSETView
from embit.liquid.transaction import LTransaction
from embit.psbt import PSBT, CompressMode
from embit.psbtview import PSBTView
from embit.script import Script, Witness, address_to_scriptpubkey
from embit.slip39 import Share, ShareSet, rs1024_create_checksum
from embit.wordlists.slip39 import SLIP39_WORDS
from embit.transaction import Transaction, TransactionInput, TransactionOutput

from .test_bech32 import VALID_ADDRESS, VALID_CHECKSUM
from .test_bip32 import DERIVE_VECTORS, FROM_BASE58_ERROR_VECTORS
from .test_bip39 import VECTORS as BIP39_VECTORS
from .test_psbt import INVALID_VECTORS as PSBT_INVALID, VALID_VECTORS as PSBT_VALID
from .test_psbtview import PSBTS
from .test_psetview import PSETS
from .test_taproot import (
    B64PSBT,
    B64SIGNED,
    DERIVED_ADDRESSES,
    TAP_PSBTS,
    TAPROOT_01,
    TAPTREE_PSBT,
)
from .test_taptree import ADDRESSES, DESCS, PUBKEYS, TPRVS, TPUBS
from .test_threading import B64PSET, BLINDED, REBLINDED, UNBLINDED
from .test_vectors_bech32 import BIP173, BIP350
from .test_vectors_descriptor import VECTORS_BY_BIP
from .test_vectors_psbt import LISTS as PSBT_LISTS, ROOT as BIP174_ROOT
from .test_vectors_psbt import vectors as psbt_vectors
from .test_vectors_schnorr import BIP340
from .test_vectors_slip39 import SLIP39
from .test_vectors_taproot import BIP341
from .test_vectors_transaction import load_json

ITERS = int(os.environ.get("EMBIT_FUZZ_ITERS", "3000"))
SEED = int(os.environ.get("EMBIT_FUZZ_SEED", "0"))
MAX_SECONDS = 1.0
ALLOWED = (EmbitError, ValueError)
COMPRESS_MODES = (CompressMode.KEEP_ALL, CompressMode.CLEAR_ALL, CompressMode.PARTIAL)

# CompactSize prefixes, extremes and non-canonical forms
COMPACT_EDGES = (
    b"\xfc",
    b"\xfd",
    b"\xfe",
    b"\xff",
    b"\xfd\xfd\x00",
    b"\xfd\xff\xff",
    b"\xfe\x00\x00\x01\x00",
    b"\xfe\xff\xff\xff\xff",
    b"\xff\x00\x00\x00\x00\x01\x00\x00\x00",
    b"\xff" + b"\xff" * 8,
    b"\xff" + b"\x00" * 7 + b"\x80",
    b"\xfe\x00\x00\x00\x02",
    b"\xfe\x01\x00\x00\x02",
    b"\xfd\x00\x00",
    b"\xfd\x01\x00",
    b"\xfd\xfc\x00",
    b"\xfe\x01\x00\x00\x00",
    b"\xfe\xff\xff\x00\x00",
    b"\xff\x01" + bytes(7),
    b"\xff\xff\xff\xff\xff\x00\x00\x00\x00",
)
INTERESTING_BYTES = (0x00, 0x01, 0x02, 0x20, 0x7F, 0x80, 0xFC, 0xFD, 0xFE, 0xFF)
# descriptor and miniscript grammar, separators and odd characters
TOKENS = (
    "(",
    ")",
    ",",
    "/",
    "*",
    "'",
    "h",
    "H",
    "<",
    ";",
    ">",
    "{",
    "}",
    "[",
    "]",
    "#",
    ":",
    "and_v(",
    "v:",
    "or_d(",
    "pk(",
    "multi(",
    "thresh(",
    "older(",
    "after(",
    "0",
    "1",
    "16",
    "2147483648",
    "4294967296",
    "99999999999999999999999",
    "-1",
    "//",
    "/<0;1>/*",
    "<>",
    "<;>",
    "{}",
    "()",
    ",,",
    " ",
    "\x00",
    "\xe9",
    "\u0661",
    "1" * 40,
)


class OracleError(AssertionError):
    """A parsed value that is not usable: no round trip, crash on use, None."""


def require(condition, message):
    if not condition:
        raise OracleError(message)


def mutate_bytes(rng, data, corpus):
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(8)
        pos = rng.randint(0, len(data))
        if op == 0 and data:  # flip one bit
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif op == 1:  # delete a range
            del data[pos : pos + rng.choice((1, 2, 4, 8, 32, 256))]
        elif op == 2:  # insert random bytes
            data[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif op == 3:  # splice a chunk of another input
            other = rng.choice(corpus)
            start = rng.randint(0, len(other))
            chunk = other[start : start + rng.randint(1, 96)]
            if rng.random() < 0.5:
                data[pos:pos] = chunk
            else:
                data[pos : pos + len(chunk)] = chunk
        elif op == 4:  # truncate
            del data[pos:]
        elif op == 5:  # CompactSize edge value
            edge = rng.choice(COMPACT_EDGES)
            if rng.random() < 0.5:
                data[pos:pos] = edge
            else:
                data[pos : pos + len(edge)] = edge
        elif op == 6 and data:  # interesting byte
            data[rng.randrange(len(data))] = rng.choice(INTERESTING_BYTES)
        elif op == 7 and data:  # repeat a chunk
            start = rng.randrange(len(data))
            chunk = data[start : start + rng.randint(1, 64)]
            data[start:start] = chunk * rng.choice((1, 2, 8))
    return bytes(data)


def mutate_str(rng, s, corpus):
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(9)
        pos = rng.randint(0, len(s))
        if op == 0:  # insert a grammar token
            s = s[:pos] + rng.choice(TOKENS) + s[pos:]
        elif op == 1:  # delete a range
            s = s[:pos] + s[pos + rng.choice((1, 2, 4, 8, 32)) :]
        elif op == 2 and s:  # replace a character
            i = rng.randrange(len(s))
            s = s[:i] + rng.choice(TOKENS) + s[i + 1 :]
        elif op == 3:  # empty the segment between two separators
            seps = [i for i, c in enumerate(s) if c in "/,()[]{}<>;: #"]
            if len(seps) > 1:
                i = rng.randrange(len(seps) - 1)
                s = s[: seps[i] + 1] + s[seps[i + 1] :]
        elif op == 4:  # truncate
            s = s[:pos]
        elif op == 5 and s:  # repeat a segment, up to very long or deep inputs
            start = rng.randrange(len(s))
            chunk = s[start : start + rng.randint(1, 16)]
            s = s[:start] + chunk * rng.choice((2, 3, 16, 128, 1024)) + s[start:]
        elif op == 6 and s:  # change case
            start = rng.randrange(len(s))
            end = start + rng.randint(1, 32)
            part = s[start:end]
            part = part.upper() if rng.random() < 0.5 else part.lower()
            s = s[:start] + part + s[end:]
        elif op == 7:  # splice part of another input
            other = rng.choice(corpus)
            start = rng.randint(0, len(other))
            s = s[:pos] + other[start : start + rng.randint(1, 48)] + s[pos:]
        elif op == 8 and s:  # swap two characters
            i, j = rng.randrange(len(s)), rng.randrange(len(s))
            chars = list(s)
            chars[i], chars[j] = chars[j], chars[i]
            s = "".join(chars)
    return s


def _mutate_list(rng, values, limit):
    values = list(values)
    for _ in range(rng.randint(1, 3)):
        op = rng.randrange(4)
        pos = rng.randint(0, len(values))
        if op == 0 and values:
            values[rng.randrange(len(values))] = rng.randrange(limit)
        elif op == 1:
            values.insert(pos, rng.randrange(limit))
        elif op == 2:
            del values[pos : pos + rng.choice((1, 2, 8))]
        else:
            del values[pos:]
    return values


def mutate_base58(rng, s, corpus):
    """Half of the mutants keep a valid checksum around a mutated payload."""
    try:
        payload = base58.decode_check(s)
    except ValueError:
        payload = None
    if payload is None or rng.random() < 0.5:
        return mutate_str(rng, s, corpus)
    return base58.encode_check(mutate_bytes(rng, payload, [payload]))


def mutate_bech32(rng, s, corpus):
    """Half of the mutants keep a valid bech32 or bech32m checksum."""
    _, hrp, data = bech32.bech32_decode(s)
    if hrp is None or rng.random() < 0.5:
        return mutate_str(rng, s, corpus)
    if rng.random() < 0.2:
        hrp = rng.choice(("bc", "tb", "bcrt", "ltc", "b", "1"))
    encoding = rng.choice((bech32.Encoding.BECH32, bech32.Encoding.BECH32M))
    s = bech32.bech32_encode(encoding, hrp, _mutate_list(rng, data, 32))
    return s.upper() if rng.random() < 0.1 else s


def mutate_address(rng, s, corpus):
    if bech32.bech32_decode(s)[1] is not None:
        return mutate_bech32(rng, s, corpus)
    return mutate_base58(rng, s, corpus)


def mutate_slip39(rng, s, corpus):
    """Half of the mutants keep a valid RS1024 checksum."""
    words = s.split()
    if rng.random() < 0.5 or any(w not in SLIP39_WORDS for w in words):
        return mutate_str(rng, s, corpus)
    data = _mutate_list(rng, [SLIP39_WORDS.index(w) for w in words[:-3]], 1024)
    data += rs1024_create_checksum(b"shamir", data)
    return " ".join(SLIP39_WORDS[i] for i in data)


def _innermost_embit_frame(exc):
    location = "?"
    for frame in traceback.extract_tb(exc.__traceback__):
        path = frame.filename.replace("\\", "/")
        if "/embit/" in path and "/tests/" not in path:
            location = "%s:%d" % (path.split("/embit/")[-1], frame.lineno)
    return location


def _show(value, limit=600):
    text = hexlify(value).decode() if isinstance(value, bytes) else repr(value)
    return text if len(text) <= limit else text[:limit] + "...(%d)" % len(text)


# ---------------------------------------------------------------- corpora --


def _parsed_psbts():
    """Seeds that parse; invalid vectors stay in the corpus as raw bytes."""
    for raw in _psbt_bytes(v2=False):
        try:
            yield PSBT.parse(raw)
        except Exception:
            continue


def _psbt_bytes(v2=True):
    raws = [a2b_base64(s) for s in PSBTS + TAP_PSBTS + [B64PSBT, B64SIGNED]]
    raws += [a2b_base64(TAPTREE_PSBT), unhexlify(TAPROOT_01)]
    raws += [unhexlify(s) for s in PSBT_VALID + PSBT_INVALID]
    # every PSBT of BIP174, BIP370 and BIP371, invalid ones included
    for _, raw in psbt_vectors(*[kind for _, kind in PSBT_LISTS]):
        if raw not in raws:
            raws.append(raw)
    if not v2:
        return raws
    upgraded = []
    for psbt in _parsed_psbts():
        psbt.version = 2
        upgraded.append(psbt.serialize())
    return raws + upgraded


def _pset_bytes():
    return [a2b_base64(s) for s in PSETS + [B64PSET, UNBLINDED, BLINDED, REBLINDED]]


def _transactions():
    txs = []
    for psbt in _parsed_psbts():
        txs.append(psbt.tx.serialize())
        for inp in psbt.inputs:
            if inp.non_witness_utxo is not None:
                txs.append(inp.non_witness_utxo.serialize())
            if inp.final_scriptwitness is not None:
                tx = psbt.tx
                tx.vin[0].witness = inp.final_scriptwitness
                txs.append(tx.serialize())
    # Bitcoin Core's tx_valid.json, BIP341's unsigned and signed transactions
    for case in load_json("bitcoin-core", "tx_valid.json"):
        if len(case) == 3:
            txs.append(unhexlify(case[1]))
    for case in BIP341["keyPathSpending"]:
        txs.append(unhexlify(case["given"]["rawUnsignedTx"]))
        txs.append(unhexlify(case["auxiliary"]["fullySignedTx"]))
    return txs


def _ltransactions():
    txs = []
    for raw in _pset_bytes():
        pset = PSET.parse(raw)
        txs.append(pset.tx.serialize())
        for inp in pset.inputs:
            if inp.non_witness_utxo is not None:
                txs.append(inp.non_witness_utxo.serialize())
    return txs


def _tx_parts(attr):
    parts = []
    for raw in _transactions():
        try:
            tx = Transaction.parse(raw)
        except ALLOWED:
            continue
        if attr == "vin":
            parts += [inp.serialize() for inp in tx.vin]
        elif attr == "vout":
            parts += [out.serialize() for out in tx.vout]
        elif attr == "script":
            parts += [out.script_pubkey.serialize() for out in tx.vout]
        else:
            parts += [inp.witness.serialize() for inp in tx.vin]
    if attr == "script":
        # BIP341's scriptPubKeys and the outputs its transactions spend
        hexes = [case["expected"]["scriptPubKey"] for case in BIP341["scriptPubKey"]]
        for case in BIP341["keyPathSpending"]:
            hexes += [utxo["scriptPubKey"] for utxo in case["given"]["utxosSpent"]]
        parts += [Script(unhexlify(h)).serialize() for h in hexes]
    parts += [Witness([b"", b"\x01" * 75, bytes(520)]).serialize(), b"\x00"]
    return parts


def _xkeys():
    keys = [v[2] for v in DERIVE_VECTORS] + [v[3] for v in DERIVE_VECTORS]
    keys += [v[0] for v in FROM_BASE58_ERROR_VECTORS] + TPUBS + TPRVS
    keys += [v[3] for v in BIP39_VECTORS]
    # BIP174's master key and the master keys of the SLIP-0039 vectors
    keys += [BIP174_ROOT.to_string()] + [v[3] for v in SLIP39 if v[3]]
    return keys


def _xkey_bytes():
    raws = []
    for key in _xkeys():
        try:
            raws.append(base58.decode_check(key))
        except ValueError:
            pass
    return raws


def _pubkeys():
    pubs = [unhexlify(p) for p in PUBKEYS]
    # BIP340's x-only keys as compressed ones, some of them off the curve
    pubs += [b"\x02" + unhexlify(row["public key"]) for row in BIP340]
    for p in list(pubs):
        try:
            pubs.append(ec.PublicKey.parse(p).sec(compressed=False))
        except ALLOWED:
            pass
    return pubs


def _signatures():
    sigs = []
    for psbt in _parsed_psbts():
        for inp in psbt.inputs:
            sigs += [sig[:-1] for sig in inp.partial_sigs.values()]
    return sigs


def _descriptors():
    key = "[abcdef12/84h/22h]" + TPUBS[0] + "/<0;1>/*"
    xprv = TPRVS[0] + "/84h/0h/0h/1/*"
    pub = PUBKEYS[0]
    descs = list(DESCS) + [
        "wpkh(%s)" % key,
        "pkh(%s)" % pub,
        "sh(wpkh(%s))" % key,
        "wsh(multi(2,%s,%s))" % (key, TPUBS[1] + "/0/*"),
        "sh(wsh(sortedmulti(1,%s,%s)))" % (pub, PUBKEYS[1]),
        "tr(%s)" % key,
        "tr(%s,{pk(%s),{multi_a(1,%s,%s),pk(%s)}})"
        % (pub, PUBKEYS[1], PUBKEYS[2], PUBKEYS[3], xprv),
        "wsh(andor(pk(%s),older(1000),thresh(2,pk(%s),s:pk(%s),sln:after(500000))))"
        % (pub, PUBKEYS[1], PUBKEYS[2]),
        "wsh(and_v(v:sha256(%s),pk(%s)))" % ("ab" * 32, pub),
        "wsh(or_i(and_v(v:hash160(%s),pk_h(%s)),0))" % ("cd" * 20, pub),
        add_checksum("wpkh(%s)" % key),
    ]
    # BIP380 to BIP390, with BIP380's key expressions in pkh() and BIP389's
    # descriptors also in the forms they expand to
    for bip, items in VECTORS_BY_BIP.items():
        for kind, _, desc, expected in items:
            descs.append(
                "pkh(%s)" % desc if bip == "380" and kind != "checksum" else desc
            )
            if bip == "389":
                descs += expected
    return descs


def _addresses():
    addrs = [a for a, _ in VALID_ADDRESS] + list(ADDRESSES) + list(DERIVED_ADDRESSES)
    # BIP173's and BIP350's addresses, valid and invalid, and BIP341's
    for lists in (BIP173, BIP350):
        for name in ("valid addresses", "invalid addresses"):
            addrs += [a for a, _ in lists[name]]
    addrs += [case["expected"]["bip350Address"] for case in BIP341["scriptPubKey"]]
    # base58 addresses last, _base58_strings() takes them from the end
    addrs += [
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
        "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",
    ]
    return addrs


def _bech32_strings():
    """BIP173's and BIP350's valid and invalid strings."""
    return [
        s
        for lists in (BIP173, BIP350)
        for k in ("valid", "invalid")
        for s, _ in lists[k]
    ]


def _base58_strings():
    return (
        _xkeys()
        + _addresses()[-4:]
        + [
            "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
            "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617",
        ]
    )


def _mnemonics():
    return [v[1] for v in BIP39_VECTORS]


def _slip39_mnemonics():
    rng = random.Random(39)
    shares = []
    for mnemonic, k, n in ((BIP39_VECTORS[0][1], 2, 3), (BIP39_VECTORS[3][1], 1, 1)):
        shares += ShareSet.generate_shares(
            mnemonic, k, n, passphrase=b"TREZOR", randint=rng.randint
        )
    # every share of the SLIP-0039 vectors, valid or not
    shares += [m for _, mnemonics, _, _ in SLIP39 for m in mnemonics]
    return shares


# ---------------------------------------------------------------- targets --


def _psbt_round_trip(cls, psbt, compress):
    first = psbt.serialize()
    second = cls.parse(first, compress=compress).serialize()
    require(first == second, "serialization is not idempotent")


def _parse_psbt(rng, data):
    compress = rng.choice(COMPRESS_MODES)
    return PSBT.parse(data, compress=compress), compress


def _check_psbt(parsed, data):
    psbt, compress = parsed
    _psbt_round_trip(PSBT, psbt, compress)


def _parse_psbt_string(rng, s):
    compress = rng.choice(COMPRESS_MODES)
    return PSBT.from_string(s, compress=compress), compress


def _view_summary(cls, data, compress, liquid=False):
    view = cls.view(BytesIO(data), compress=compress)
    for i in range(view.num_inputs):
        view.input(i)
        view.vin(i)
    for i in range(view.num_outputs):
        view.output(i)
        view.vout(i)
    if liquid:
        # Elements lets outputs omit the explicit asset and amount, so their
        # vouts may not serialize, and fees are explicit outputs.
        return None
    try:
        view.fee()
    except ALLOWED:
        pass
    return (
        view.tx_version,
        view.locktime,
        [view.vin(i).serialize() for i in range(view.num_inputs)],
        [view.vout(i).serialize() for i in range(view.num_outputs)],
    )


def _parse_view(rng, data):
    compress = rng.choice(COMPRESS_MODES)
    return _view_summary(PSBTView, data, compress)


def _check_view(seen, data):
    # Both parsers read the same transaction, or the view rejects it too.
    try:
        psbt = PSBT.parse(data)
    except ALLOWED:
        return
    tx = psbt.tx
    expected = (
        tx.version,
        tx.locktime,
        [vin.serialize() for vin in tx.vin],
        [vout.serialize() for vout in tx.vout],
    )
    require(seen == expected, "PSBTView and PSBT disagree")


def _parse_pset(rng, data):
    compress = rng.choice(COMPRESS_MODES)
    return PSET.parse(data, compress=compress), compress


def _check_pset(parsed, data):
    pset, compress = parsed
    _psbt_round_trip(PSET, pset, compress)


def _parse_psetview(rng, data):
    compress = rng.choice(COMPRESS_MODES)
    return _view_summary(PSETView, data, compress, liquid=True)


def _round_trip(parsed, data):
    require(parsed.serialize() == data, "serialize(parse(data)) != data")


def _check_compact(value, data):
    require(compact.to_bytes(value) == data, "non-canonical CompactSize accepted")


def _check_hdkey_string(key, s):
    require(key.to_string() == s, "to_string(from_string(s)) != s")


def _check_descriptor(desc, s):
    first = str(desc)
    second = str(Descriptor.from_string(first))
    require(first == second, "to_string is not idempotent")
    if desc.is_taproot:
        desc.taptree.tweak()
    else:
        desc.script_pubkey()


def _check_address(sc, s):
    require(isinstance(sc, Script), "returned a non-Script")
    require(sc.script_type() is not None, "returned a non-standard script")


def _parse_bech32(rng, s):
    hrp = s[: s.rfind("1")].lower() if rng.random() < 0.7 else rng.choice(("bc", "tb"))
    return hrp, bech32.decode(hrp, s)


def _check_bech32(parsed, s):
    hrp, (ver, prog) = parsed
    if ver is not None:
        require(bech32.encode(hrp, ver, prog) == s.lower(), "decode/encode mismatch")


def _check_base58(raw, s):
    require(base58.encode_check(raw) == s, "decode_check/encode_check mismatch")


def _check_mnemonic(entropy, s):
    require(bip39.mnemonic_from_bytes(entropy) == s, "mnemonic round trip")


def _check_share(share, s):
    require(share.mnemonic() == " ".join(s.split()), "share round trip")


def _check_none(parsed, data):
    pass


def _bytes_target(parse, check, corpus):
    return (mutate_bytes, parse, check, corpus)


def _str_target(parse, check, corpus, mutate=mutate_str):
    return (mutate, parse, check, corpus)


def _plain(fn):
    return lambda rng, data: fn(data)


TARGETS = {
    "psbt": lambda: _bytes_target(_parse_psbt, _check_psbt, _psbt_bytes()),
    "psbt_string": lambda: _str_target(
        _parse_psbt_string,
        _check_psbt,
        [b2a_base64(r).strip().decode() for r in _psbt_bytes()[:12]]
        + [hexlify(r).decode() for r in _psbt_bytes()[12:20]],
    ),
    "psbtview": lambda: _bytes_target(_parse_view, _check_view, _psbt_bytes()),
    "transaction": lambda: _bytes_target(
        _plain(Transaction.parse), _round_trip, _transactions()
    ),
    "transaction_input": lambda: _bytes_target(
        _plain(TransactionInput.parse), _round_trip, _tx_parts("vin")
    ),
    "transaction_output": lambda: _bytes_target(
        _plain(TransactionOutput.parse), _round_trip, _tx_parts("vout")
    ),
    "script": lambda: _bytes_target(
        _plain(Script.parse), _round_trip, _tx_parts("script")
    ),
    "witness": lambda: _bytes_target(
        _plain(Witness.parse), _round_trip, _tx_parts("witness")
    ),
    "compact": lambda: _bytes_target(
        _plain(compact.from_bytes), _check_compact, list(COMPACT_EDGES) + [b"\x00"]
    ),
    "hdkey": lambda: _bytes_target(_plain(HDKey.parse), _round_trip, _xkey_bytes()),
    "hdkey_string": lambda: _str_target(
        _plain(HDKey.from_string), _check_hdkey_string, _xkeys(), mutate_base58
    ),
    "pubkey": lambda: _bytes_target(
        _plain(ec.PublicKey.parse), _round_trip, _pubkeys()
    ),
    "signature": lambda: _bytes_target(
        _plain(ec.Signature.parse), _check_none, _signatures()
    ),
    "schnorrsig": lambda: _bytes_target(
        _plain(ec.SchnorrSig.parse),
        _round_trip,
        [bytes(range(64))] + [unhexlify(row["signature"]) for row in BIP340],
    ),
    "descriptor": lambda: _str_target(
        _plain(Descriptor.from_string), _check_descriptor, _descriptors()
    ),
    "address": lambda: _str_target(
        _plain(address_to_scriptpubkey), _check_address, _addresses(), mutate_address
    ),
    "bech32": lambda: _str_target(
        _parse_bech32,
        _check_bech32,
        _addresses() + VALID_CHECKSUM + _bech32_strings(),
        mutate_bech32,
    ),
    "base58": lambda: _str_target(
        _plain(base58.decode_check), _check_base58, _base58_strings(), mutate_base58
    ),
    "bip39": lambda: _str_target(
        _plain(bip39.mnemonic_to_bytes), _check_mnemonic, _mnemonics()
    ),
    "slip39": lambda: _str_target(
        _plain(Share.parse), _check_share, _slip39_mnemonics(), mutate_slip39
    ),
    "pset": lambda: _bytes_target(_parse_pset, _check_pset, _pset_bytes()),
    "psetview": lambda: _bytes_target(_parse_psetview, _check_none, _pset_bytes()),
    "ltransaction": lambda: _bytes_target(
        _plain(LTransaction.parse), _round_trip, _ltransactions()
    ),
}


def check_one(parse, check, rng, data):
    """Returns None or the failure (kind, innermost embit frame, message)."""
    start = time.perf_counter()
    failure = None
    try:
        parsed = parse(rng, data)
    except ALLOWED:
        pass
    except Exception as e:
        failure = (type(e).__name__, _innermost_embit_frame(e), str(e)[:80])
    else:
        try:
            check(parsed, data)
        except OracleError as e:
            failure = ("oracle", str(e), "")
        except Exception as e:
            kind = "oracle:%s" % type(e).__name__
            failure = (kind, _innermost_embit_frame(e), str(e)[:80])
    if failure is None and time.perf_counter() - start > MAX_SECONDS:
        failure = ("slow", "%d items" % len(data), "")
    return failure


def run_target(name, iterations=None, seed=None):
    """Fuzz one target. Returns {failure class: [count, shortest input, message]}."""
    mutate, parse, check, corpus = TARGETS[name]()
    iterations = ITERS if iterations is None else iterations
    seed = SEED if seed is None else seed
    rng = random.Random(seed * 1000003 + zlib.crc32(name.encode()))
    failures = {}
    for i in range(iterations):
        data = mutate(rng, corpus[i % len(corpus)], corpus)
        failure = check_one(parse, check, rng, data)
        if failure is not None:
            entry = failures.setdefault(failure[:2], [0, data, failure[2]])
            entry[0] += 1
            if len(data) < len(entry[1]):
                entry[1], entry[2] = data, failure[2]
    return failures


def format_failures(name, failures):
    lines = ["%s: %d failure classes" % (name, len(failures))]
    for (kind, where), (count, data, message) in sorted(failures.items()):
        lines.append(
            "  %s at %s x%d %s\n    input: %s"
            % (kind, where, count, message, _show(data))
        )
    return "\n".join(lines)


class FuzzTest(TestCase):
    def fuzz(self, name):
        failures = run_target(name)
        if failures:
            self.fail(format_failures(name, failures))

    def test_psbt(self):
        self.fuzz("psbt")

    def test_psbt_string(self):
        self.fuzz("psbt_string")

    def test_psbtview(self):
        self.fuzz("psbtview")

    def test_transaction(self):
        self.fuzz("transaction")

    def test_transaction_input(self):
        self.fuzz("transaction_input")

    def test_transaction_output(self):
        self.fuzz("transaction_output")

    def test_script(self):
        self.fuzz("script")

    def test_witness(self):
        self.fuzz("witness")

    def test_compact(self):
        self.fuzz("compact")

    def test_hdkey(self):
        self.fuzz("hdkey")

    def test_hdkey_string(self):
        self.fuzz("hdkey_string")

    def test_pubkey(self):
        self.fuzz("pubkey")

    def test_signature(self):
        self.fuzz("signature")

    def test_schnorrsig(self):
        self.fuzz("schnorrsig")

    def test_descriptor(self):
        self.fuzz("descriptor")

    def test_address(self):
        self.fuzz("address")

    def test_bech32(self):
        self.fuzz("bech32")

    def test_base58(self):
        self.fuzz("base58")

    def test_bip39(self):
        self.fuzz("bip39")

    def test_slip39(self):
        self.fuzz("slip39")

    def test_pset(self):
        self.fuzz("pset")

    def test_psetview(self):
        self.fuzz("psetview")

    def test_ltransaction(self):
        self.fuzz("ltransaction")
