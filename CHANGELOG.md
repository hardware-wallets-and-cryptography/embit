# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.11.0] – 2026-12-2x

### Added

- Add a `verify_utxos` argument to `PSBT.fee()`, `PSBT.sign_with()`,
  `PSBT.sign_input_with_tapkey()`, `PSBTView.sign_with()`,
  `PSBTView.sign_input()` and `PSBTView.sign_input_with_tapkey()`.
- Add `PSBTView.fee()` and `PSBTView.verify()`.
- Add `InputScope.signing_script`, which returns the script to sign only
  after checking `redeem_script` and `witness_script` against the input UTXO.
- Add an optional `compressed` argument to `PublicKey.sec()` that overrides
  the key's compression without changing the key.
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
- Code that caught `IndexError` or `AttributeError` for missing or invalid
  previous outputs should catch `PSBTError`.

## [0.10.0] - 2026-12-21

### Changed

- The `secp256k1` submodule now tracks `hardware-wallets-and-cryptography/secp256k1-bitcoin-core`
  (a mirror of upstream `bitcoin-core/secp256k1`, pinned to `v0.8.0`, branch `shared--pin`) at `secp256k1/libsecp256k1`, instead of the
  `secp256k1-zkp` fork. `make` in `secp256k1/` enables only the ecdh, recovery,
  extrakeys and schnorrsig modules.
- The ctypes backend finds the local `make` output in
  `secp256k1/build/libsecp256k1_<system>_<arch>.<ext>` and no longer looks in
  `secp256k1/*/.libs`.
- The ctypes backend uses the current libsecp256k1 API:
  `secp256k1_ec_seckey_negate`, `secp256k1_ec_seckey_tweak_add`,
  `secp256k1_ec_seckey_tweak_mul`, `secp256k1_schnorrsig_sign32` and
  `secp256k1_schnorrsig_verify` with `msglen`. Schnorr operations need
  libsecp256k1 0.2.0 or newer; with an older library embit falls back to pure
  Python. `schnorrsig_sign()` accepts only `nonce_function=None`, and
  `extra_data` must be 32 bytes.
- Pure-Python Schnorr signing without aux data now uses 32 zero bytes, as BIP 340
  and libsecp256k1 do. Signatures made without aux data have different (still
  valid) bytes than in 0.9.0 and earlier, and now match the ctypes backend.
- `PrivateKey.schnorr_sign()` passes 32 zero bytes of aux data explicitly, so its
  signatures are the same on every backend, including the older libsecp256k1
  inside the f469-disco MicroPython `secp256k1` module, which skips the aux step
  when none is given.

### Fixed

- The ctypes backend declares the argument types of `secp256k1_ecdh()` and
  `secp256k1_ecdsa_signature_normalize()`. Without them the context pointer was
  truncated to 32 bits, which crashed the interpreter with some libraries.
- `ecdsa_recoverable_signature_serialize_compact()` in the ctypes backend reads
  the recovery id through an `int` pointer. It wrote into a 1-byte buffer.
- `ecdsa_sign()` in the ctypes backend rejects extra data that isn't 32 bytes,
  empty data included. libsecp256k1 read 32 bytes from any buffer it got.
- `ec_privkey_negate()` in the ctypes backend raises `ValueError` for a secret
  of 0 or n or more. It returned the secret 0.

## [0.9.0] - 2026-12-20

### Removed

- Liquid support: embit is Bitcoin-only. The `embit.liquid` package and all
  its modules (`addresses`, `blech32`, `blip32`, `descriptor`, `finalizer`,
  `networks`, `pset`, `psetview`, `slip77`, `transaction`) are gone, and with
  them PSET, confidential transactions, blinded descriptors and Liquid
  addresses. Code that imports from `embit.liquid` fails with `ImportError`;
  for example, import `ser_string` from `embit.psbt` instead of
  `embit.liquid.psetview`.
- The secp256k1-zkp functions of the ctypes backend. Only Liquid used them, so
  embit no longer needs a zkp-enabled libsecp256k1 build. A standard
  libsecp256k1 is enough. Removed:
  - generator: `generator_parse()`, `generator_generate()`,
    `generator_generate_blinded()`, `generator_serialize()`
  - Pedersen commitment: `pedersen_commitment_parse()`,
    `pedersen_commitment_serialize()`, `pedersen_commit()`,
    `pedersen_blind_generator_blind_sum()`, `pedersen_verify_tally()`
  - rangeproof: `rangeproof_rewind()`, `rangeproof_verify()`,
    `rangeproof_sign()`
  - surjectionproof: `surjectionproof_initialize()`,
    `surjectionproof_generate()`, `surjectionproof_verify()`,
    `surjectionproof_serialize()`, `surjectionproof_parse()`
- Library selection in the ctypes backend: when several libsecp256k1 builds are
  installed, embit no longer picks the one that exports the zkp functions.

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
