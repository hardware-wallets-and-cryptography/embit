# Overview

## Basics

Almost all classes have `.parse(bytes)` and `.serialize()` functions to create class instances from bytearray and other way around. They can also read from / write to streams like files or `ByteIO` objects using `read_from(stream)` and `write_to(stream)` methods.

The only exception is `Descriptor` that is purely string-based and doesn't have any binary representation.

For example:

```python
# parsing pubkey from bytes
from embit.ec import PublicKey
from binascii import unhexlify
pub = PublicKey.parse(b"\x02\x01\x8a\x76\x85\x41\xc9\x46...\x85")

# reading raw transaction from file
from embit.transaction import Transaction
with open("raw.tx", "rb") as f:
	tx = Transaction.read_from(f)

# serialize to bytes
sec = pub.serialize()
# write to binary file
with open("raw2.tx", "wb") as f:
	tx.write_to(f)
```

Some classes also have string representations. If they don't - we assume hex representation. You can use `.from_string()` and `.to_string()` methods for that, or just call `str(something)`:

```python
from embit.bip32 import HDKey
from embit.ec import PublicKey, PrivateKey

xpub = HDKey.from_string("xpub6BysnKqL9EKxKwWxrgwU97FBNybxNZKKfGQgqurJy3BYGSJZBk4biPTzJCCMZ5wsqfxskrrUiJYQexJFX7qkA4DYB2DiADY7Fcto4wxLva4")
prv = PrivateKey.from_string("L16MDExY5qQ6ABZCvRRD3v3rXV4R3y2THZu56eFLLnGjhbqX7Gq7")
# hex representation:
pub = PublicKey.from_string("02018a768541c946e907bd6961f403edd820e76cddb40cefb3c5cf3ae47cea6186")
```


## Modules

Library is splitted into modules, list of modules sorted by topic:

**Keys:**

- [ec](./ec/README.md) - individual elliptic curve keys (`PrivateKey`, `PublicKey`) and signatures (`Signature`, `SchnorrSig`)
- [bip39](./bip39.md) - helper functions for mnemonics
- [bip32](./bip32.md) - extended private and public keys (`HDKey`)

**Scripts:**

- [script](./script.md) - basic bitcoin scripts (`Script`) and helper functions
- [descriptor](./descriptor/README.md) - descriptors (`Descriptor`) and miniscript functions

**Transactions:**

- [transaction](./transaction.md) - raw transactions (`Transaction`)
- [psbt](./psbt.md) - psbt transactions (`PSBT`)
- [psbtview](./psbtview.md) - RAM-optimized pbst transaction for embedded devices, doesn't read the whole transaction to memory but only gets the part you need right now (`PSBTView`)

**Helpers:**

- [networks](./networks.md) - constants for different Bitcoin networks
- [base58](./base58.md) encoding - used for WIFs and legacy addresses
- [bech32](./bech32.md) encoding - used for segwit and taproot addresses
- [compact](./compact.md) - often used for serializations
- [hashes](./hashes.md) - common bitcoin hash functions like `tagged_hash`, `double_sha256` etc

**Extensions / experimental:**
- [liquid](./liquid/README.md) - support for confidential assets, liquid transactions, blinded descriptors and psets (elements version of psbt)
- [slip39](./slip39.md) - shamir secret sharing scheme

## Errors and limits

embit runs on signers that parse PSBTs, transactions, descriptors, keys and
addresses coming from an untrusted host. Its parsers follow the rules below.

### Errors

- The parsers of untrusted input (`parse()`, `read_from()`, `from_string()`,
  `from_base58()`, `PSBTView.view()` and its accessors,
  `address_to_scriptpubkey()`) raise only `EmbitError` subclasses or
  `ValueError` for malformed input. They don't raise `IndexError`, `TypeError`,
  `OverflowError`, the built-in `KeyError`, `RecursionError` or `RuntimeError`,
  and they don't return a partial or wrong result instead. Passing the wrong
  type, such as a text stream where bytes are expected, is the caller's mistake
  and may raise `TypeError`.
- `EmbitError` (`embit.base`) is not a `ValueError`: catch both. Its
  subclasses are `ECError` (`embit.ec`), `HDError` (`embit.bip32`),
  `TransactionError` (`embit.transaction`), `PSBTError` (`embit.psbt`) and
  `DescriptorError` (`embit.descriptor.errors`), with `MiniscriptError` and
  `ArgumentError` below it.
- `compact` raises `ValueError`, like `compact.to_bytes()`.

### Size and depth limits

Each limit is a named constant. Parsers check it as they read, so oversized
input is refused early.

| Constant                                      | Value               | Applies to                                                                                       | Error                                     |
| --------------------------------------------- | ------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------- |
| `compact.MAX_SIZE`                            | `0x02000000`        | every length prefix and item count, through [`compact.read_size()`](./compact.md); PSBTv2 counts | `ValueError`; `PSBTError` for PSBT counts |
| `base58.MAX_DECODE_LENGTH`                    | 1000 characters     | `base58.decode()` and `decode_check()`                                                           | `ValueError`                              |
| `descriptor.miniscript.MAX_MINISCRIPT_DEPTH`  | 16 levels           | miniscript nesting; each wrapper counts as a level                                               | `MiniscriptError`                         |
| `descriptor.taptree.MAX_TAPTREE_DEPTH`        | 128 levels (BIP341) | `tr()` script trees                                                                              | `MiniscriptError`                         |
| `Multi.MAX_KEYS` (`descriptor.miniscript`)    | 20                  | `multi()`, `sortedmulti()`                                                                       | `MiniscriptError`                         |
| `MultiA.MAX_KEYS` (`descriptor.miniscript`)   | 999                 | `multi_a()`, `sortedmulti_a()`                                                                   | `MiniscriptError`                         |
| `descriptor.descriptor.MAX_P2SH_SCRIPT_SIZE`  | 520 bytes           | the script of `sh()`                                                                             | `DescriptorError` or `MiniscriptError`    |
| `descriptor.descriptor.MAX_P2WSH_SCRIPT_SIZE` | 3600 bytes          | the script of `wsh()`                                                                            | `DescriptorError` or `MiniscriptError`    |
| `descriptor.taptree.MAX_TAPSCRIPT_SIZE`       | 329482 bytes        | Taproot leaf scripts                                                                             | `MiniscriptError`                         |
| `Number.MAX` (`descriptor.arguments`)         | 2^31 − 1            | miniscript numbers (`older()`, `after()`, thresholds)                                            | `ArgumentError`                           |

The script size limits are those of Bitcoin Core. Descriptor parsing applies
them while it reads, so an oversized string stops early, and checks the
compiled script exactly once the types are checked. They don't apply to
`Miniscript` parsed on its own or to objects built in code.

### PSBTs, transactions, keys and addresses

- PSBTs: the BIP174, BIP370 and BIP371 field rules (fixed field sizes,
  required lock times, unique keys, 4-byte fingerprints, strict DER partial
  signatures, Taproot signatures, Merkle roots, and control blocks of
  33 + 32m bytes with m at most 128) raise `PSBTError`. So does an output index
  past `non_witness_utxo` in the UTXO accessors. Details are in
  [psbt](./psbt.md#what-the-two-utxo-fields-prove).
- Transactions: a witness serialization without any witness raises
  `TransactionError` ([transaction](./transaction.md#serialization)).
- Public keys: coordinates must be below the field size p, and hybrid
  (`06`/`07`) keys are refused; otherwise `ECError`, on both backends.
- WIF private keys: the version byte must be the `wif` prefix of a network in
  `embit.networks.NETWORKS`; otherwise `ECError`
  ([PrivateKey](./ec/private_key.md#from_wif)).
- Extended keys: a short serialization or a derivation past depth 255 raises
  `HDError`.
- Addresses: `address_to_scriptpubkey()` and `Script.from_address()` accept
  bech32 addresses only with the HRP of a network in `embit.networks.NETWORKS`,
  otherwise `EmbitError`. Liquid addresses go through
  `embit.liquid.addresses.addr_decode()`.

### Descriptors and miniscript

- Checksums: `Descriptor.from_string()` checks a BIP380 checksum when the
  string has a `#`, before parsing. A wrong checksum, one that isn't 8
  characters, or a second `#` raises `DescriptorError`; a descriptor without a
  checksum is accepted. `embit.descriptor.checksum.check_checksum(desc)` runs
  the check and returns the descriptor without its checksum.
- Uncompressed keys are refused in segwit contexts (`DescriptorError`).
- Miniscript type checks follow BIP379's correctness rules. embit doesn't
  implement Bitcoin Core's sanity checks (`IsSane()`: non-malleability,
  timelock mixing, op and stack limits, duplicate keys), so a miniscript that
  type checks is accepted even where Core would call it unsafe.
- Descriptor objects compare, hash and `serialize()` by their string form.

### secp256k1 backends

- Both backends, libsecp256k1 through ctypes and pure Python, raise
  `ValueError` for invalid input: invalid secrets and tweaks, recovery ids
  outside 0–3, malformed compact and DER encodings, wrong argument lengths,
  signing extra data that isn't `None` or 32 bytes, and invalid blind sum
  arguments (ctypes only).
- ECDSA signatures verify only with a low S, S ≤ (n − 1) / 2 (BIP146). The
  pure-Python `Signature.parse()` refuses a higher S with `ValueError`; with
  libsecp256k1 such a signature parses and then fails `verify()`.
- One exception: the ctypes `ecdh()` raises `RuntimeError` for an invalid
  scalar, which `PrivateKey.ecdh()` can't pass to it.
- `EMBIT_REQUIRE_BACKEND=1` makes the backend tests fail instead of skipping
  when no library loads ([Testing](/README.md#testing)).

Other changes callers can see, such as the Liquid modules' namespaces, are in
`CHANGELOG.md` under `[Unreleased]`.
