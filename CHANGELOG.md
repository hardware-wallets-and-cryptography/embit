# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] – 2026-12-00

### Added

- `compact.MAX_SIZE` (`0x02000000`, as in Bitcoin Core) and
  `compact.read_size()`, which reads a length or count and checks it against
  `MAX_SIZE`.
- `base58.MAX_DECODE_LENGTH` (1000 characters).
- `MAX_P2SH_SCRIPT_SIZE` (520) and `MAX_P2WSH_SCRIPT_SIZE` (3600) in
  `embit.descriptor.descriptor`, the largest `sh()` and `wsh()` scripts a
  descriptor may compile to.
- `MAX_TAPSCRIPT_SIZE` (329482) in `embit.descriptor.taptree`, the largest
  script a Taproot leaf in a descriptor may compile to, as in Bitcoin Core.
- `descriptor.checksum.check_checksum()`, which checks a descriptor's BIP380
  checksum, if it has one, and returns the descriptor without it.

### Changed

- `base58.decode()` and everything decoding base58 (keys, WIF, addresses)
  raise `ValueError` for strings longer than `base58.MAX_DECODE_LENGTH`
  instead of decoding them in quadratic time: a 1 MB address took minutes.
- `HDKey.parse()`, `read_from()`, `from_base58()` and `from_string()` raise
  `HDError` for an extended key shorter than 78 bytes. They used to raise
  `IndexError`, or `ECError` when only part of the key was missing.
- `bip32.parse_path()` (and `HDKey.derive()` with a string path, descriptor
  key origins) raises `HDError` for an empty element such as `m//1`, which
  raised `IndexError`, and for indexes outside `[0, 2^32)` or hardened
  indexes outside `[0, 2^31)`. Those parsed before and failed on derivation
  with `OverflowError`; `-1h` was read as the non-hardened index `2^31 - 1`.
- `slip39.Share.parse()` raises `ValueError` instead of `SyntaxError` for
  non-zero padding bits, and `ValueError` for shares shorter than 20 words
  (which raised `IndexError`) or with more than 8 bits of padding (which were
  accepted), as SLIP-0039 requires.
- `slip39.ShareSet` and `ShareSet.recover_mnemonic()` raise `ValueError`
  instead of `TypeError` for shares with different identifiers or iteration
  exponents, and `ValueError` for an empty list of shares, which raised
  `IndexError`.
- `script.address_to_scriptpubkey()` and `Script.from_address()` raise
  `EmbitError` for a base58 address with an unknown version byte, which
  returned `None`, and for a payload that is not 20 bytes, which returned a
  malformed script.
- `script.address_to_scriptpubkey()` and `Script.from_address()` raise
  `EmbitError` for a bech32 or bech32m address whose human-readable part
  belongs to no network in `embit.networks.NETWORKS` (`bc`, `tb`, `bcrt`), as
  Bitcoin Core does. Such addresses, like the `tc1` ones that BIP173 and
  BIP350 list as invalid, returned a script. Liquid addresses are decoded by
  `embit.liquid.addresses.addr_decode()`.
- `ec.Signature.parse()` and `read_from()` raise `ECError` for input shorter
  than two bytes, which raised `IndexError`.
- On the pure-Python backend, `ec.PublicKey.parse()`, `read_from()` and
  `from_xonly()`, and everything parsing public keys, raise `ECError` for a
  key whose x or y coordinate is not below the field size p, as libsecp256k1
  does and BIP340 requires. The coordinate was reduced mod p, so such a key
  parsed as a different one: BIP340's key that "exceeds the field size"
  parsed as the key with x = 1.
- `HDKey.child()` and `derive()` raise `HDError` before deriving past depth
  255, which raised `ValueError` from the depth byte after the child key was
  computed, and for a negative index, which raised `OverflowError`.
- Descriptors raise `DescriptorError` for an empty derivation index such as
  `xpub.../0//1` or `<0;;1>`, which raised `IndexError`.
- Derivation indexes must be ASCII decimal digits, as BIP32 paths and BIP380
  key expressions are written. `bip32.parse_path()` (and `HDKey.derive()`
  with a string path, descriptor key origins) raises `HDError`, and descriptor
  derivations after a key raise `ArgumentError`, for anything else. Python's
  `int()` let `-0`, `+5`, ` 5`, `1_0` and non-ASCII digits through (BIP380
  lists `[deadbeef/-0/-0/-0]` as invalid), and raised `ValueError` for other
  non-numbers such as `*h`. Descriptor key origins with a trailing `/`, also
  invalid in BIP380, raise `ArgumentError`.
- Miniscript numbers (thresholds and timelocks) must have at least one digit
  and be at most 2^31 - 1, or parsing raises `ArgumentError`, as in Bitcoin
  Core. An empty number such as `older()` was read as 0 and accepted in
  Taproot leaves, and a 1 MB number took minutes to parse.
- Miniscript nested deeper than `MAX_MINISCRIPT_DEPTH` (16 fragments and
  wrappers, `embit.descriptor.miniscript`) raises `MiniscriptError` while
  parsing. Deep nesting raised `RecursionError` (at about 1000 levels on
  CPython and below 20 on MicroPython 1.12 with a 32 KB stack).
- Taproot trees in `tr()` descriptors deeper than BIP341's 128 levels
  (`MAX_TAPTREE_DEPTH`, `embit.descriptor.taptree`) raise `MiniscriptError`.
  They were accepted, and very deep ones raised `RecursionError`.
- `multi()` and `sortedmulti()` take at most 20 keys, and `multi_a()` and
  `sortedmulti_a()` at most 999, as in Bitcoin Core (`MAX_PUBKEYS_PER_MULTISIG`
  and `MAX_PUBKEYS_PER_MULTI_A`). Parsing raises `MiniscriptError` at the first
  extra key; any number of keys was accepted before.
- Taproot leaves in `tr()` descriptors get the miniscript type checks that
  `wsh()` already ran, and `TapLeaf` raises `MiniscriptError` for a leaf that
  fails them. Leaves such as `multi_a(2,K)`, `and_v(pk(A),pk(B))` or
  `v:pk(K)` were accepted and produced outputs whose script path can't be
  spent, and `multi_a(1)` raised `IndexError` when the output script was
  computed.
- Miniscript `andor(X,Y,Z)` and `and_n(X,Y)` raise `MiniscriptError` unless X
  is both dissatisfiable ("d") and unit ("u"), as BIP379 requires ("X is
  Bdu"). An X with only one of the two, such as `1`, `l:older(1)` or
  `and_v(v:pk(A),pk(B))`, was accepted in `wsh()`, `sh()` and Taproot leaves.
- Miniscript `multi_a()` and `sortedmulti_a()` are "d" and "u" but not "n"
  (nonzero), as BIP379 specifies; they had the properties of `multi()`. Taproot
  leaves such as `j:multi_a(1,A,B)`, or `j:` over a fragment that took "n"
  from `multi_a()`, raise `MiniscriptError`; they were accepted.
- `tr()` descriptors whose multipath keys have different numbers of branches,
  such as `<0;1>` and `<2;3;4>`, raise `DescriptorError`, as BIP389 requires.
  They parsed and failed only when the extra branch was derived. Keys without
  a multipath specifier still combine with any length.
- Segwit descriptors (`wpkh()`, `wsh()`, `tr()` and their Taproot leaves)
  raise `DescriptorError` for uncompressed public keys and uncompressed WIF
  private keys, as BIP382 and BIP386 require. They produced outputs that can't
  be spent under standard policy. `pkh()` and `sh()` still take them.
- `sh()` descriptors whose redeem script is larger than 520 bytes, such as
  `multi()` with more than 15 compressed keys, and `wsh()` miniscript larger
  than 3600 bytes raise `DescriptorError`, as in Bitcoin Core. Funds sent to
  such a P2SH output can never be spent, and spending such a P2WSH output is
  not relayed.
- Miniscript in `sh()`, `wsh()` and Taproot leaves stops parsing as soon as its
  script is larger than the limit and raises `MiniscriptError`, as Bitcoin
  Core's miniscript parser does. `sh()` and `wsh()` scripts used to be parsed
  to the end before their size was checked: 1 MB of keys in `wsh()` took 2.3 s
  on the pure-Python backend. Taproot leaves larger than `MAX_TAPSCRIPT_SIZE`
  (329482 bytes, Bitcoin Core's `MaxScriptSize()` for Tapscript) were accepted.
- `Descriptor.from_string()` checks the checksum after `#`, as BIP380 and
  Bitcoin Core's `CheckChecksum()` require, and raises `DescriptorError` when
  it does not match the descriptor, is not 8 characters long or follows a
  second `#`. Anything after `#` used to be ignored, so a descriptor changed
  after its checksum was computed still parsed. Descriptors without a
  checksum parse as before. The new `descriptor.checksum.check_checksum()`
  runs the check on its own.
- `compact.read_from()` and `compact.from_bytes()` raise `ValueError` instead
  of `RuntimeError` on truncated input, and reject integers that are not in
  their shortest encoding (for example `fd0100` for `1`), as Bitcoin Core's
  `ReadCompactSize()` does. Transactions, scripts, PSBTs and PSETs using such
  lengths or counts are now rejected.
- Lengths and counts above `compact.MAX_SIZE` in scripts, witnesses,
  transactions, PSBT and PSET keys and values, `PSBTView` and `PSETView` raise
  `ValueError` before anything is read for them. They used to raise
  `OverflowError` or request the declared length from the stream.
- PSBTv2 and PSET input and output counts (`PSBT_GLOBAL_INPUT_COUNT`,
  `PSBT_GLOBAL_OUTPUT_COUNT`) above `compact.MAX_SIZE` raise `PSBTError` in
  `PSBT.parse()` and `PSBTView.view()`. `PSBTView.fee()` and `verify()` raised
  `OverflowError` for counts of 2^63 and more.
- PSBTv2 and PSET inputs raise `PSBTError` in `PSBT.parse()` and
  `PSBTView.input()` unless `PSBT_IN_REQUIRED_TIME_LOCKTIME` is a 4-byte
  timestamp of at least 500000000 and `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` a
  4-byte block height from 1 to 499999999, as BIP370 and Bitcoin Core require.
  Any value was kept as an unknown field before.
- PSBT and PSET inputs raise `PSBTError` in `PSBT.parse()` and
  `PSBTView.input()` for a `PSBT_IN_TAP_KEY_SIG` or `PSBT_IN_TAP_SCRIPT_SIG`
  signature that is not 64 or 65 bytes, and for a `PSBT_IN_TAP_LEAF_SCRIPT`
  whose control block is not 33 + 32m bytes with m at most 128 or whose value
  lacks the leaf version (BIP371, BIP341). Such fields were accepted. Malformed
  control blocks that used to fail later with another error, such as `ECError`,
  now raise `PSBTError`.
- PSBT and PSET inputs raise `PSBTError` in `PSBT.parse()` and
  `PSBTView.input()` for a `PSBT_IN_TAP_INTERNAL_KEY` or
  `PSBT_IN_TAP_MERKLE_ROOT` key with key data and for a Merkle root that is
  not 32 bytes, and outputs in `PSBT.parse()` and `PSBTView.output()` for a
  `PSBT_OUT_TAP_INTERNAL_KEY` key with key data, as BIP371 and Bitcoin Core
  require. Such fields were accepted.
- PSBT and PSET inputs and outputs raise `PSBTError` in `PSBT.parse()`,
  `PSBTView.input()` and `PSBTView.output()` for a second
  `PSBT_IN_TAP_BIP32_DERIVATION`, `PSBT_IN_TAP_INTERNAL_KEY`,
  `PSBT_IN_TAP_MERKLE_ROOT`, `PSBT_OUT_TAP_INTERNAL_KEY` or
  `PSBT_OUT_TAP_BIP32_DERIVATION` with the same key, and compressed inputs for
  a second `PSBT_IN_NON_WITNESS_UTXO`, as BIP174 and Bitcoin Core require.
  The first or the last value was kept.
- PSBTs and PSETs raise `PSBTError` for a BIP32 derivation shorter than its
  4-byte fingerprint, as BIP174, BIP371 and Bitcoin Core require: in
  `PSBT.parse()` for `PSBT_GLOBAL_XPUB`, and in `PSBT.parse()`,
  `PSBTView.input()` and `PSBTView.output()` for `PSBT_IN_BIP32_DERIVATION`,
  `PSBT_OUT_BIP32_DERIVATION` and the origin in `PSBT_IN_TAP_BIP32_DERIVATION`
  and `PSBT_OUT_TAP_BIP32_DERIVATION`. Such values were read as a fingerprint
  of 0 to 3 bytes.
- PSBT and PSET inputs raise `PSBTError` in `PSBT.parse()` and
  `PSBTView.input()` for a `PSBT_IN_PARTIAL_SIG` that is not a BIP66 strict
  DER signature followed by a defined sighash type, as Bitcoin Core requires.
  Any value was accepted. Signatures with a high S value still parse, as in
  Core.
- `embit.liquid.pset`, `embit.liquid.psetview` and `embit.liquid.transaction`
  import names explicitly instead of with `*`. Every embit class, function and
  constant that was importable from them still is (for example `ser_string`
  from `embit.liquid.psetview`), but the standard library helpers and modules
  that the star imports passed on are not: `hexlify`, `unhexlify`,
  `a2b_base64`, `b2a_base64`, `bip32` and `script` from `embit.liquid.pset`
  and `embit.liquid.psetview`, and also `BytesIO`, `OrderedDict`, `gc`, `sys`,
  `ec`, `hashes`, `secp256k1` and `slip77` from `embit.liquid.psetview`.
  Import them from their own modules.
- `embit.liquid.blip32`, `embit.liquid.pset` and `embit.liquid.transaction` no
  longer import modules they don't use, so `sys` (`embit.liquid.blip32`),
  `compact`, `BytesIO` and `OrderedDict` (`embit.liquid.pset`), and `io` and
  `hashes` (`embit.liquid.transaction`) can't be imported from them any more.
- `embit.descriptor.base` and `embit.util.key` no longer import modules they
  don't use, so `BytesIO` (`embit.descriptor.base`) and `random`
  (`embit.util.key`) can't be imported from them any more.
- `InputScope.utxo`, `script_pubkey` and `is_taproot`, `PSBT.utxo()`, and
  `PSBT.fee()` and `PSBT.sign_with()` with `verify_utxos=False` raise
  `PSBTError` for an input whose output index is past the outputs of its
  `non_witness_utxo`, which Bitcoin Core checks before using it. They raised
  `IndexError`; the checked `fee()` and `sign_with()` already raised
  `PSBTError` from `verify()`.
- On the pure-Python backend, `ecdsa_signature_parse_der()` raises
  `ValueError` and `embit.util.key.ECPubKey.verify_ecdsa()` returns False for a
  DER signature of 0 or 1 bytes; both raised `IndexError`.
- On the pure-Python backend, `ecdsa_signature_parse_compact()`, and so
  `ecdsa_recoverable_signature_parse_compact()`, raise `ValueError` for an R or
  S of n or more, as libsecp256k1 does; they returned a signature that no key
  verifies.

### Fixed

- Legacy `SIGHASH_SINGLE` sighashes (`Transaction.sighash_legacy()`,
  `PSBTView.sighash_legacy()`, and signing with `PSBT` and `PSBTView`) for any
  input but the first blanked the earlier outputs with the value `0xffffffff`
  where Bitcoin Core uses -1, so their signatures were invalid. The P2PKH, P2PK
  and P2WPKH signatures in Bitcoin Core's `tx_valid.json` verify now.
- Taproot sighashes with `SIGHASH_SINGLE` or `ANYONECANPAY`
  (`Transaction.sighash_taproot()`, `PSBTView.sighash_taproot()`, and signing
  with `PSBT` and `PSBTView`) didn't follow BIP341, so their signatures were
  invalid. An ANYONECANPAY input hashed its whole serialization, with scriptSig
  and sequence, where BIP341 hashes only the outpoint, and `SIGHASH_SINGLE`
  hashed its output where BIP341 hashes the output's SHA256. The BIP341 test
  vectors pass now. `Transaction.sighash_taproot()` also raises
  `TransactionError` instead of `IndexError` for `SIGHASH_SINGLE` without an
  output at the input's index.
- `PSBT` and `PSET` replaced an input's sequence of 0 with `0xffffffff` when
  they built the transaction (`PSBT.tx`, `PSET.tx`, `PSET.blinded_tx`). A
  PSBTv0 with such an input serialized to a different unsigned transaction,
  and `PSBT` computed sighashes and signatures for that transaction rather than
  the one in the PSBT, which `PSBTView` signs. When every input had sequence 0,
  the re-serialized transaction no longer enforced its nLockTime. A sequence of
  0 is kept now; only a missing PSBTv2 sequence defaults to `0xffffffff`.
- `embit.util.key.generate_privkey()` drew keys from the non-cryptographic
  `random` module. Nothing in embit calls it; it uses `misc.secure_randint()`
  (the OS random source) now.
- Bare `except:` clauses (backend detection, `repr()`, Liquid unblinding)
  also caught `KeyboardInterrupt` and `SystemExit`; they catch `ImportError` or
  `Exception` now.
- Mutable default arguments were shared between instances: every
  `InputScope()`, `OutputScope()`, `PSBT()` and Liquid scope created without
  `unknown` used the same dict, so an unknown key parsed into one made the next
  report "Duplicated key", and `Transaction()` instances shared their `vin` and
  `vout` lists, and `AllowedDerivation` shared its default indexes. Defaults
  are created per instance now.
- `slip39.Share.mnemonic()` padded 160- and 240-bit shares, whose value needs
  no padding, with an extra 10-bit word, producing a mnemonic that does not
  parse. The 128- and 256-bit shares that `ShareSet.generate_shares()` creates
  are unchanged.
- Liquid PSET issuance value, inflation keys amount and input value fields
  must be 8 bytes and the output blinder index 4 bytes; longer values parsed
  and then failed to serialize with `OverflowError`. They raise `PSBTError`.
- Liquid `LTransaction.parse()`, `read_from()` and `read_vout()` accepted
  truncated fixed-size fields and proofs, returning a transaction that does not
  serialize back to its input. They raise `TransactionError` now, also for a
  witness flag other than 0 or 1.
- `Transaction.parse()`, `read_from()` and `read_vout()` accepted the witness
  serialization (marker and flag) when every input's witness was empty or
  there were no inputs, and Liquid `LTransaction` its witness flag when every
  witness was empty, returning a transaction that serialized to other bytes,
  without them. Both raise `TransactionError` now ("Superfluous witness
  record"), as Bitcoin Core and Elements do, also for the previous
  transactions in PSBTs and PSETs.
- `slip39.ShareSet.recover()` raised `IndexError` for a share whose group
  index is not below the group count. The group index is the share's x
  coordinate, which the SLIP-0039 reference implementation accepts.
- `script.address_to_scriptpubkey()` accepts all-uppercase bech32 and bech32m
  addresses, which BIP173 allows and which were rejected with `EmbitError`.
- A PSBTv2 output without `PSBT_OUT_AMOUNT` or `PSBT_OUT_SCRIPT` made
  `PSBTView.vout()`, `output()`, `fee()` and signing raise `TypeError`. Both
  `PSBT.parse()` and `PSBTView` now raise `PSBTError` for a missing,
  duplicated or non-8-byte amount and a missing or duplicated script; `PSBT`
  used the last of two amounts and `PSBTView` the first. `PSBT.parse()` also
  requires each PSBTv2 input's previous txid and output index, as `PSBTView`
  already did. Liquid `PSET` outputs may still omit both fields, as Elements
  allows for blinded and fee outputs.
- `PSBT.parse()` read the global unsigned transaction with segwit detection,
  so BIP174's valid PSBTs whose transaction has no inputs failed with
  `TransactionError` (the zero input count looked like a segwit marker), and a
  transaction serialized with witnesses, which BIP174 forbids, was accepted.
  It is read without witnesses now, as `PSBTView` already did; data after it
  raises `PSBTError` instead of `EmbitError`.
- A Taproot BIP32 derivation in a PSBT input or output could declare up to
  2^64 - 1 leaf hashes and keep parsing in a loop of empty reads. Parsing now
  stops with `PSBTError` at the first missing hash.
- `Descriptor.script_pubkey()`, `address()`, `witness_script()` and
  `redeem_script()` ignored a fixed derivation path after an extended key, so
  `wpkh(xpub/0/5)` gave the address of the xpub itself (BIP380 key
  expressions; the BIP381-387 test vectors with such keys failed). The path
  is applied now. Ranged descriptors (with `*` or `<a;b>`) are unchanged and
  still need `derive()`.
- `PSBT.parse()` created an input or output scope for every count a PSBTv2
  declared before reading any (about 1.5 KB each, so 100,000 inputs took
  156 MB), and `PSBTView.fee()` and `verify()` allocated a byte per declared
  input before reading them. Scopes are now created as they are read and the
  view reads every input first, so a count larger than the PSBT fails at the
  end of the stream.
- `bip32.detect_version()` raised `TypeError` for an empty path (`"m"` or
  `[]`) unless a network was given, because it looked the version up in the
  `network` argument instead of the detected network. It now returns the
  default version of the main network, as for any other path it can't
  classify.
- The ctypes backend never set the argument types of `secp256k1_ecdh()`: its
  list named `CFUNCTYPE`, which is not a ctypes type, and the `TypeError`
  from assigning it was ignored, so ctypes passed the 64-bit context pointer
  as a 32-bit C `int`. Shared secrets were not affected, as libsecp256k1 reads
  the context only to report illegal arguments. The hash function argument is
  declared as a pointer now.
- The ctypes backend's `pedersen_blind_generator_blind_sum()` gave
  libsecp256k1 the caller's last value blinding factor to write the result
  over: `bytes()` of a `bytes` object is that object, not the copy the binding
  meant to pass. The caller's object changed in place, even a constant such as
  `b"\x00" * 32`, and 32 bytes were written into a shorter one. A PSET with an
  output asset that isn't 32 bytes made `PSET.blind()` overwrite an input's
  blinding factor, or its own zero constant for every later call. The result
  is written into a buffer of the binding's own now.
- The ctypes backend's `pedersen_blind_generator_blind_sum()` passed its
  arguments to libsecp256k1 unchecked: a `num_inputs` not below the number of
  values made libsecp256k1 abort the process, fewer blinding factors than
  values crashed it, and factors shorter than 32 bytes were read past their
  end. `PSET.blind()` reached the first case with a PSET whose blinding
  outputs' assets aren't 32 bytes, and the last with a short input blinding
  factor. These raise `ValueError` now, as do longer factors and empty lists.
- On the pure-Python backend, an ECDSA signature whose S is (n - 1) / 2, the
  largest S that BIP146 and libsecp256k1 count as low, was treated as high:
  `ec.Signature.parse()` raised `ValueError` for it, `PublicKey.verify()`
  returned False for a valid one, and `ecdsa_signature_normalize()` turned it
  into a high S. Only an S above (n - 1) / 2 counts as high now.
- The ctypes backend's `ecdsa_recoverable_signature_parse_compact()` passed
  any recovery id to libsecp256k1, whose illegal argument callback aborted the
  process for one outside 0 to 3, and its `ecdsa_recover()` used the last two
  bits of a recovery id byte above 3; the pure-Python backend accepted the id
  4. Both raise `ValueError` for these now.
- The ctypes backend's `ecdsa_recoverable_signature_serialize_compact()` gave
  libsecp256k1 a 1-byte buffer for the recovery id, which libsecp256k1 writes
  as a C `int`: every call wrote past the buffer, and the id read back was
  right only on little-endian hosts. It is returned through an `int` now.
- On the pure-Python backend, `ec_privkey_add()` and `ec_pubkey_add()` reduced
  a tweak of n or more mod n, `ec_privkey_add()` accepted an invalid secret
  and returned the secret 0, and `ec_pubkey_add()` returned None for the point
  at infinity, where libsecp256k1 refuses them. BIP32 child derivation, which
  adds with them, could return keys BIP32 calls invalid instead of raising, as
  it does on libsecp256k1. They raise `ValueError` now.
- The ctypes backend never set the argument types of
  `secp256k1_ecdsa_signature_normalize()`, so ctypes passed the 64-bit context
  pointer as a 32-bit C `int`. `ecdsa_signature_normalize()` results were not
  affected, as libsecp256k1 reads the context there only to report illegal
  arguments. Its argument types are declared now.
- `ec_privkey_negate()` of a secret of 0 or n or more returned the secret 0
  on the ctypes backend, which ignored libsecp256k1's refusal, and n or 0 on
  the pure-Python backend, which raised `OverflowError` above n. Both raise
  `ValueError` now.
- On the ctypes backend, `ecdsa_sign()` took `b""` as extra data and
  `schnorrsig_sign()` took auxiliary data of any length, so libsecp256k1, which
  reads 32 bytes from that pointer, read past the end of the buffer (or ignored
  the bytes after the 32nd). Both raise `ValueError` for extra data that isn't
  `None` or 32 bytes now; `ec.PrivateKey.sign()` and
  `ec.PrivateKey.schnorr_sign()` pass only `None` or 32 bytes.
- On the pure-Python backend, `ecdsa_sign()` signed with extra data of any
  length, where libsecp256k1's RFC6979 nonce function takes 32 bytes and the
  ctypes and MicroPython backends raise `ValueError`. It raises `ValueError` for
  extra data that isn't `None` or 32 bytes now.
- `ec.PrivateKey.from_wif()` (and `from_base58()`, descriptors with WIF keys)
  raises `ECError` for a WIF whose version byte belongs to no network in
  `embit.networks.NETWORKS`, as Bitcoin Core's `DecodeSecret()` refuses any
  prefix but its chain's. Such a WIF parsed into a key without a network,
  whose `wif()`, and the `to_string()` of a descriptor holding it, raised
  `TypeError`.
- `hash()` of a `script.Witness` raised `TypeError`, as its `__hash__()`
  hashed the list of items, so witnesses could not go in sets or be dict
  keys. A witness hashes its serialization now, like every embit object, so
  equal witnesses have equal hashes.
- `PSBT.sign_with()` and `PSBTView.sign_with()` (and the PSET classes that
  inherit them) raised `AttributeError` when the signer was an extended
  private descriptor key, or a descriptor holding one such as
  `wpkh(<xprv>)`, and that key's own public key was in an input's script:
  they called `sign()` on the descriptor key, which has none. They sign with
  its private key now, as they do for a WIF descriptor key.
- `PSBT.sign_with()` and `PSBTView.sign_with()` counted one signature twice
  when the signer's own key, in an input's script, was also in the input's
  BIP32 derivations (the signer's fingerprint with an empty path, or a
  descriptor key's origin path): they returned 2 for the one partial
  signature they added. The count now matches the signatures added.
- `InputScope.update()` and `OutputScope.update()` replaced the Taproot
  internal key with the other scope's even when it had none, so
  `PSBTView.write_to()` dropped `PSBT_IN_TAP_INTERNAL_KEY` from every input
  it merged a `sign_with()` signature stream into (`extra_input_streams`),
  and `PSBT_OUT_TAP_INTERNAL_KEY` from outputs merged with
  `extra_output_streams`; `PSBTView.sign_input()` dropped it from the scope
  it merged `extra_scope_data` into. A scope without an internal key now
  keeps the existing one, as Bitcoin Core's PSBT merge does.
- `==`, `hash()` and `serialize()` raised `NotImplementedError` for
  `Descriptor`, `Miniscript`, `TapTree` and `Number` objects, and
  `to_string()` did for the last three: `DescriptorBase` built them on a
  `write_to()` that no descriptor class has. `TapLeaf.to_string()` raised
  `UnicodeDecodeError`. They now use the string form, which `str()` already
  gave: `to_string()` returns it, `serialize()` returns it as ASCII bytes,
  and descriptors with the same string compare equal and hash the same.
  `TapLeaf.serialize()` and `Key.serialize()` are unchanged.

## [Unreleased] – 2026-12-11

### Added

- Add a `verify_utxos` argument to `PSBT.fee()`, `PSBT.sign_with()`,
  `PSBT.sign_input_with_tapkey()`, `PSBTView.sign_with()`,
  `PSBTView.sign_input()` and `PSBTView.sign_input_with_tapkey()`.
- Add `PSBTView.fee()` and `PSBTView.verify()`. `PSETView.fee()` raises
  `NotImplementedError`; use `PSET.fee()`.
- Add `InputScope.signing_script`, which returns the script to sign only
  after checking `redeem_script` and `witness_script` against the input UTXO.
- Add an optional `compressed` argument to `PublicKey.sec()` that overrides
  the key's compression without changing the key.
- Add a `verify_utxos` argument, default `False`, to `PSET.fee()`,
  `PSET.sign_with()`, `PSETView.sign_input()` and `PSETView.sign_with()`.
- Add "Signing is not fee approval" guidance to the `PSBT` and `PSBTView`
  API docs and the docs README.

### Changed

- Verify every input's previous transaction (`non_witness_utxo`) by default
  before `PSBT` and `PSBTView` fee calculation and signing. Inputs with only
  `witness_utxo` are accepted only when every input is P2TR and no signature
  uses `SIGHASH_ANYONECANPAY`.
- Check that `redeem_script` and `witness_script` match the input UTXO before
  signing or computing a non-Taproot sighash.
- Compare the full compressed public key when checking non-Taproot BIP32
  derivations, and sign only with derived keys that appear in the input script.
- Reject PSBTv2 inputs with a duplicate or wrong-length
  `PSBT_IN_PREVIOUS_TXID`, `PSBT_IN_OUTPUT_INDEX` or `PSBT_IN_SEQUENCE`.
- Make `InputScope.verify()` check the previous output index, the cached
  output kept by compressed parsing, and that `witness_utxo` matches the
  previous transaction. A failed check clears `is_verified`. An out-of-range
  index raises `PSBTError` instead of `IndexError`.
- Make `InputScope.update()` replace the previous-transaction proof as a unit
  and clear the verified flag.
- Make `PSBT.sign_input_with_tapkey()` reject a caller-supplied input scope
  whose outpoint or UTXO differs from the PSBT's input.
- Make `PSBTView.sign_input()` verify `extra_scope_data` against the
  transaction outpoint and the amounts `fee()` reported.
- Read `PSBTView` inputs and outputs once per view. `vin()`, `input()`,
  `output()`, `vout()` and the sighash digests use these values; a later read
  that differs raises `PSBTError`. `clear_cache()` starts a new read.
- Parse each `PSBTView` input once per view for Taproot sighashes instead of
  once per signature.
- Update `examples/explorer.py` to fetch previous transactions for all inputs
  and print the verified fee, and `examples/psbt.py` to verify a synthetic
  previous transaction.

### Fixed

- Fix SegWit detection so a legacy input is not signed with the BIP143 sighash
  only because `witness_utxo` is present.
- Fix `PSBTView` Taproot sighashes reusing stale cached amount and scriptPubKey
  hashes.
- Raise `PSBTError` instead of `AttributeError` from `InputScope.is_taproot`
  when the input UTXO is missing.
- Raise `PSBTError` when a PSBTv2 input read by `PSBTView` lacks its previous
  txid or output index.
- Fix `PSBTView.sign_input_with_tapkey()` computing the sighash from the
  stream instead of the input scope it signs, which ignored
  `extra_scope_data`.

### Security

- Mitigate the SegWit v0 fee attack: a host can no longer combine signatures
  from two requests with different false `witness_utxo` amounts into a
  transaction that pays a higher fee than the one shown.
- Prevent `PSBTView` from signing outputs, outpoints or sequences that differ
  from those `fee()` checked when the underlying stream changes between reads.
  `PSETView` pins inputs only; its outputs are committed by `hash_outputs()`.

### Compatibility

- `PSBT.fee()`, `PSBT.sign_with()`, `PSBT.sign_input_with_tapkey()` and the
  `PSBTView` signing methods raise `PSBTError` for SegWit v0 or mixed inputs
  that carry only `witness_utxo`. Add the previous transactions, or pass
  `verify_utxos=False` to keep the old unchecked behavior; that path is not
  safe for fee approval.
- `verify_utxos` accepts only `True` or `False`; other values raise
  `PSBTError`.
- Signing and non-Taproot `sighash()` raise `PSBTError` for inputs with a
  missing or mismatched `redeem_script` or `witness_script`. `sign_with()` may
  already have signed earlier inputs; discard the PSBT after this error.
- A non-Taproot BIP32 derivation whose public key differs in parity now raises
  `PSBTError`, and derived keys absent from the input script no longer sign.
- PSBTv2 inputs with duplicate or wrong-length outpoint fields fail to parse.
- `PSBTView` raises `PSBTError` if the stream changes after a value was read.
  Do not call `clear_cache()` between `fee()` and signing.
- `PSET.sign_input_with_tapkey()` and `PSETView.sign_input_with_tapkey()`
  default to `verify_utxos=True` with the strict policy, without the
  Taproot-only exception. Other Liquid fee and signing methods keep unchecked
  defaults.
- Code that caught `IndexError` or `AttributeError` for missing or invalid
  previous outputs should catch `PSBTError`.

## [0.8.2] - 2026-08-08

### Changed

- Align PSBT version parsing and serialization with BIP 174 and BIP 370 across
  `PSBT` and `PSBTView`.

## [0.8.1] - 2026-06-01

### Added

- Add support for Taproot key spend signature in PSBT - `PSBT_IN_TAP_KEY_SIG`.
- Add miniscript boolean literal support for `0` and `1`.
- Add GitHub Actions CI for Python 3.10, 3.11, 3.12, and 3.13.
- Add release hardening workflows for package verification, dependency review,
  CodeQL scanning, release SBOM generation, and PyPI Trusted Publisher
  publishing.
- Add package inspection and artifact verification tools.
- Add `SECURITY.md`, `RELEASING.md`, `CODEOWNERS`, and package content policy
  documentation.
- Add hashed development constraints, `poetry.lock`, Ruff configuration, and
  updated development tooling.

### Changed

- Declare CPython support as Python 3.10+ in package metadata.
- Update secp256k1 ctypes backend discovery to prefer repo-local build outputs,
  then system `libsecp256k1`, then system `secp256k1`, then the legacy in-tree
  `src/embit/util/prebuilt` path.
- Use pure-Python fallbacks for optional secp256k1 modules when the loaded
  ctypes library does not expose the required symbols.
- Make BIP39 mnemonic validation stricter by rejecting leading spaces, trailing
  spaces, double spaces, newline-separated words, phrases shorter than 12 words,
  and phrases longer than 24 words.
- Enforce BIP39 entropy length of 16 to 32 bytes, in multiples of 4.
- Change several invalid input paths from `assert` checks to explicit
  `ValueError` or `embit`-specific exceptions.
- Use deterministic insertion order when collecting PSBT signing derivations and
  derived keypairs, making signing output reproducible.
- Update README and docs to describe pure Python artifacts, optional ctypes
  backend lookup, package inspection, security reporting, and release process.

### Fixed

- Fix descriptor parser offset handling for `tr(...)`, `sh(wsh(...))`,
  `wsh(...)`, `sh(wpkh(...))`, `wpkh(...)`, `pkh(...)`, and `sh(...)`.
- Fix descriptor and miniscript branch counting.
- Fix miniscript `t:` wrapper validation so it only accepts `V` fragments.
- Fix MicroPython test source path precedence so local sources are preferred.
- Fix the MicroPython-style unittest shim so `assertRaises(...) as exc` stores
  the caught exception.
- Fix CPython import discrimination so the repo-local `secp256k1/` build
  directory is not accidentally treated as an empty module.

### Removed

- Remove bundled native `libsecp256k1` binaries from package artifacts.
- Remove native libraries, `.pth` files, startup hook files, nested
  distributions, and unexpected metadata payloads from allowed package contents.

### Security

- Harden release artifacts to verify that no native binaries, install-time
  hooks, `.pth` files, nested distributions, or unexpected metadata payloads are
  shipped.
- Add dependency review gating for newly added dependencies.
- Add CodeQL scanning for Python and GitHub Actions workflows.
- Add release checksums, SBOM generation, and build provenance attestations.

### Compatibility

- CPython users now need Python 3.10 or newer.
- Users who need the ctypes backend must provide a compatible system
  `libsecp256k1`; otherwise `embit` falls back to pure Python where possible.
- Liquid and ZKP operations still require a secp256k1 library exposing the
  required ZKP symbols.
- Applications that accepted BIP39 phrases with extra whitespace or newline
  separators should normalize input before passing it to `embit`.
- Some invalid inputs now raise `ValueError` or `embit`-specific errors instead
  of `AssertionError`.
