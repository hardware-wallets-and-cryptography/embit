# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
