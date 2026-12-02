# embit hardening notes

Everything needed to continue and finish the embit hardening task lives in this
folder; nothing outside the repository is needed. Start here.

- [`HARDENING_PROMPT.md`](HARDENING_PROMPT.md): the task. The original prompt
  plus per-item status (`↳` lines) with commit evidence, last updated at the end
  of session 6 (S6). Sections 3 and 4 hold the defect tables and the metrics;
  section 9 describes the final report.
- This file: the current state, next steps, decisions, tools, environment and
  working conventions (the "continuation notes").
- [`mpy-cross.md`](mpy-cross.md): how to run the M11 MicroPython syntax check.
- [`gate.sh`](gate.sh): the pre-commit gate.
- [`tools/`](tools): fuzz drivers and differential-check tools (S6 added the
  namespace and AST comparisons).
- [`scratch/`](scratch): one-off check scripts from sessions 3 to 6,
  [`scratch/s5-probes/`](scratch/s5-probes) (MicroPython stack probe and shim),
  and [`scratch/s6/`](scratch/s6) (S6 differential scripts) with
  [`scratch/s6/probes/`](scratch/s6/probes) (MicroPython, annotation and mypy
  probes).
- `drafts/`: removed in S6 once T2 was committed; put commit message drafts in
  a new `drafts/` or outside the repository, and delete them once committed.
- [`sources/`](sources): pinned copies of every upstream file the commits cite
  (Bitcoin Core, Elements, BIPs, SLIP-0039, Trezor vectors), with sha256 sums.
- [`archive/`](archive): the notes of sessions 1 to 4, historical only.

The folder is committed on the hardening branch (user decision after S5,
2026-12-01): the task file and the notes are versioned with the work they
describe. It isn't packaged (`MANIFEST.in` doesn't include it), and CI's checks
cover `src` and `tests` only.

## Resume prompt (paste into the next run)

> Continue the embit hardening task in `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit` on branch `hardening/hardening-robustness-new`. First read `hardening-notes/README.md` (the continuation notes) and `hardening-notes/HARDENING_PROMPT.md` (the task, with its status). Recreate `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening` and `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-vectors` if they are gone (the "Environment" section of `hardening-notes/README.md`), check that the gate (`bash hardening-notes/gate.sh`) is green, then work through the "Next steps" of `hardening-notes/README.md` in order. The rules are: one defect per commit, each with its regression test, CHANGELOG entry and Core/BIP citation; run the gate before every commit; don't push. After every commit ask user if we should stop and update the notes or continue. When you stop, update the ↳ annotations in `hardening-notes/HARDENING_PROMPT.md` and the continuation notes in `hardening-notes/README.md`, and commit them on their own as `hardening-notes: ...`.

## State

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`. Branch `hardening/hardening-robustness-new`, created from `dev-split-6ed1571236` @ `0358ac7`; that branch no longer exists locally, and `master` is the older `2b375a3`.
  - Code: 75 commits up to `9b14c33` (S1 25, S2 9, S3 5, S4 9, S5 7, S6 20). The notes commits (`hardening-notes: ...`) change only this folder; the first one, `5726f2e`, also added the two git-ignored folders to `.gitignore`.
  - The user pushed the branch up to `5726f2e` after S5. The 20 S6 commits and the S6 notes commit are local; don't push.
  - For the report, list the code commits with `git log --oneline 0358ac7..HEAD --invert-grep --grep='^hardening-notes:'` (75 at `9b14c33`).
- Working tree: clean after the S6 notes commit. `README.md` matches the branch and has T2's paragraph (`3a389aa`).
- The stashes belong to the user; leave them alone. Do not even try to read or inspect them.
- No extra worktrees: S6 removed `hardening-notes/embit-hardening/head` at the end (recreate it as in Tools).
- The repo `.venv` is Python 3.13.18, with the pinned tools black 26.3.1, ruff 0.15.11, mypy 1.19.1, pytest 9.0.3, coverage 7.13.5, build 1.2.2.post1 (all in `constraints-dev.txt`). Never recreate it. Under 3.13 its black prints a py314-target warning, so the gate takes black from the `hardening-notes/embit-hardening/py315` venv.
- Measured at `9b14c33`:
  - Gate: 275 passed, 84 skipped, 453 subtests on 3.10, 3.13 and 3.15, the committed harness included (18 skips are ctypes backend tests, 66 are documented vector strict skips).
  - libsecp256k1 (`DYLD_LIBRARY_PATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/secp-lib EMBIT_REQUIRE_BACKEND=1`): 293 passed, 66 skipped (only the vector strict skips), 453 subtests.
  - M12, `pytest tests/tests/test_vectors_*.py`: 21 passed, 66 skipped, 453 subtests on both backends.
  - M2, `pytest tests/tests/test_fuzz.py` with coverage on, as in CI: 23 passed in 13.5 s (3.10), 10.9 s (3.13), 6.7 s (3.15). M3 was not re-run in S6 (S5: 200,000 mutants per target passed at `0242374`, same harness).
  - black clean; `mpy-cross` compiles 49 of 49 files.
  - ruff: 0 (`ruff check src`, in CI since `7cc0b39`).
  - mypy: 104 (97 in `liquid/`, 7 outside: `descriptor/arguments.py` 3, `util/ctypes_secp256k1.py` 3, `slip39.py` 1). No `# type: ignore` in `src` yet.
  - Coverage: 77.73% line without the harness (5054/6502, `liquid/` omitted; S5 measured 77.56% this way). The M9 command (`pytest --cov=embit --cov-branch`, harness included): 78.33% line (5093/6502), 75.92% with branches (1952/2778). Per module (M9 command): bip32 87.28, compact 93.02, ec 94.36, psbt 93.76, psbtview 90.62, script 92.05, transaction 96.88, bech32 98.86, base58 100, bip39 98.82; descriptor/arguments 91.44, base 58.33, checksum 98.18, descriptor 82.05, miniscript 77.50, taptree 86.29; ctypes_secp256k1 10.17.
  - M13: build and `verify_package_artifacts.py --dist-dir hardening-notes/embit-hardening/dist` pass; no test or vector file in the wheel or sdist.
  - MicroPython stack depth: not re-measured; no S6 change adds recursion (S5: parsing survives 25 levels on the 32 KB stack, 68 on 80 KB).
- Constraints checked at `9b14c33`: the `secp256k1/secp256k1-zkp` gitlink is `d9560e0`; `.gitmodules`, `RELEASING.md` and the release workflows untouched (`ci.yml` has S1's black step and S6's ruff step); in `src` and `tests`, no added line matches `# noqa`, `type: ignore` or `pragma: no cover`; S6 removed the reason-less file-level `# ruff: noqa: F403` of `util/secp256k1.py` (now a per-file ignore in `pyproject.toml`, with its reason).
- User decisions in S6:
  - No `Co-authored-by` trailer on commits (the user's edit of Working conventions, committed with these notes).
  - T4: the Liquid modules import names explicitly and keep re-exporting every embit class, function and constant through redundant aliases (`X as X`); standard library helpers and module objects are no longer re-exported (option 1 of 4; Specter DIY imports `ser_string` from `embit.liquid.psetview`).
  - Fold `dab3db7` (the fix of a regression in `77ccc97`) into `77ccc97`: now `f9c37c5`, followed by `677a6bd`.
  - Stop before T5 part H and update the notes; every script used for checks lives in this folder (`tools/`, `scratch/s6/`).

## Commits (oldest first)

Each commit's regression test is listed in `HARDENING_PROMPT.md`, section 3.

```
6d208d2 style: format src and tests with black 26.3.1                           T1/M7
1b7c401 style: skip the black formatting commit in git blame                    T1
289afba ci: check formatting with black                                         M7
bd639f7 compact: raise ValueError and reject non-canonical integers             D2
14de528 compact, script, transaction, psbt, psbtview: bound lengths by MAX_SIZE D1
4557dd3 psbt: stop reading Taproot leaf hashes at the end of the value          review
192ed3b psbt, psbtview: require one amount and script per PSBTv2 output         D3
dbe282a bip32: reject extended keys shorter than 78 bytes with HDError          D4
f26fc96 bip32, descriptor: reject empty and out-of-range derivation elements    D5
2d989e9 descriptor: limit miniscript nesting to 16 levels                       D6
a70e295 descriptor: reject Taproot trees deeper than 128 levels                 D11
db32a87 bip32: raise HDError before deriving past depth 255                     D12
1206b87 ec: reject DER signatures shorter than two bytes with ECError           fuzzer
45bbd80 script: reject base58 addresses with unknown prefixes or bad lengths    D8
3c56ad1 script: accept uppercase bech32 addresses                               review
5fbe1e8 slip39: check share length and raise ValueError for bad padding         fuzzer
4cd5537 slip39: raise ValueError for inconsistent share sets                    fuzzer/review
6b251d7 liquid: reject truncated fields in Liquid transactions                  fuzzer
cd39430 liquid: require fixed sizes for PSET integer fields                     fuzzer
125305b psbt, transaction, script, descriptor: stop sharing mutable defaults    D7
ee66cd0 slip39: don't pad share values that fill whole words                    fuzzer
ac06f60 base, hashes, util, liquid: narrow bare except clauses                  D9
f77913f util: generate pure-Python keys from the OS random source               D10
e46d69e base58: reject strings longer than 1000 characters before decoding      M5
2279338 misc, descriptor: parse long descriptors in linear time                 M5
---- session 2 ----
8ea3f86 descriptor: limit multi() to 20 keys and multi_a() to 999               S1 open item
acd59af descriptor: type-check miniscript in Taproot leaves                     review
604fe75 descriptor: require equal multipath lengths in tr()                     review (BIP389)
898be77 psbt, psbtview: don't allocate for PSBTv2 counts before reading scopes  S1 open item
231b954 descriptor: apply fixed derivation paths in scripts and addresses       T6 vectors (silently wrong result)
612e34d bip32, descriptor: accept only decimal digits in derivation indexes     T6 vectors (BIP380)
bb0e04b descriptor: reject uncompressed keys in segwit descriptors              T6 vectors (BIP382/386/387)
c7ba0c9 descriptor: limit sh() scripts to 520 bytes and wsh() to 3600           T6 vectors (BIP383)
484cfaf psbt: read the global unsigned transaction without witnesses            T6 vectors (BIP174)
---- session 3 ----
8b14481 psbt: check the range of BIP370 required locktimes                      T6 vectors (BIP370)
38a58ac psbt: check the sizes of Taproot signatures and control blocks          T6 vectors (BIP371)
088e0ef psbt, liquid: keep an input sequence of 0                               BIP341 vectors (silently wrong result)
da4abd3 transaction, psbtview: follow BIP341 for SINGLE and ANYONECANPAY sighashes  BIP341 vectors
ed9ea52 transaction, psbtview: blank legacy SIGHASH_SINGLE outputs with value -1   review + Core tx_valid.json
---- session 4 ----
02d017b tests: add the BIP340 test vectors                                      T6
58d9419 tests: check BIP341's scriptPubKey cases and key path signatures        T6
6ac5a0e script: reject bech32 addresses of unknown networks                     T6 vectors (BIP173/350, Core key_io.cpp)
8ddb29a tests: add the BIP173 and BIP350 test vectors                           T6
0c8534a tests: add the SLIP-0039 test vectors                                   T6
9fab012 tests: add the BIP174, BIP370 and BIP371 test vectors                   T6
bb1fbed tests: add the BIP380 to BIP390 descriptor test vectors                 T6
04eb12b tests: list the upstream vectors that the tests already copy            T6
456ad14 descriptor: verify descriptor checksums                                 BIP380 (user-approved)
---- session 5 ----
84a4aec descriptor: stop parsing miniscript at Bitcoin Core's script size limits  M5 (Core miniscript.h)
bec3162 psbt: reject malformed BIP371 internal key and merkle root fields       S3 review group A
3a2ee3b psbt: reject duplicate Taproot fields and compressed previous transactions  S3 review group B
99bbcef psbt: require a 4-byte fingerprint in BIP32 derivations                 S3 review group C
52dc88d psbt: require DER partial signatures with a defined sighash type        S3 review group D
8e708f5 util: reject public key coordinates that are not below the field size  fuzzer (BIP340 seeds)
0242374 transaction, liquid: reject witness serializations without a witness    fuzzer (long runs)
---- session 6 ----
3a389aa tests: add a deterministic fuzz harness for the parsers of untrusted input   T2
77287e1 tests: pin that BIP39 seeds hash the mnemonic and passphrase as given       section 7 (NFKD)
392ccaf liquid: import names explicitly instead of with *                            T4 F403/F405 (user decision)
86cdca0 descriptor, liquid, misc, util: resolve unused imports                       T4 F401
48f3f12 descriptor, liquid, psbt, psbtview, transaction: drop unused loop variables  T4 B007
c565afb liquid, psbt, psbtview, script: rename ambiguous length variables            T4 E741
f443fa4 liquid, psbtview, slip39, transaction, util: wrap long comments and docstrings  T4 E501
12870fe descriptor, liquid, transaction, util: fix the remaining style findings      T4 E713 E731 F841 E401 E721
6a8e1c4 ec, psbt: raise from None inside except blocks                               T4 B904
ecad683 pyproject: configure ruff for MicroPython and the backend star import        T4 B905, F403
7cc0b39 ci: check src with ruff                                                      T4 / M6
5978365 descriptor: declare the attributes that miniscript fragments define          T5 part A
d32df68 misc: let mypy check the CPython branch of the backend import                T5 part B
75eb47c ec: type the values that serialization returns                               T5 part C
781fbde bip32: look up an empty path's version in the detected network               T5 review (defect)
e72e37e bip32: type HDKey's key as a private or public key                           T5 part D
f9c37c5 psbt, psbtview: check an input's output index before using its previous tx   T5 review (defect, Core)
677a6bd psbt: declare the types of PSBT scope fields                                 T5 part E
418052c psbtview: return what the input passes cache                                 T5 part F
9b14c33 util: declare the ECDH hash function argument as a pointer                   T5 review (defect, libsecp256k1)
```

S5 tests:

- `84a4aec`: `test_parsing::test_script_size_is_bounded_while_parsing` (limit, limit + 1 and 4 × limit for `sh()`, `wsh()`, `sh(wsh())` and a Taproot leaf, with `stream.tell()` showing where parsing stopped; and the running count of every fragment and wrapper against its compiled size). CHANGELOG: Added (`MAX_TAPSCRIPT_SIZE`) and Changed.
- `bec3162`: `test_taproot::test_taproot_internal_key_and_merkle_root_fields`. Changed; `docs/api/psbt.md`.
- `3a2ee3b`: `test_parsing::test_psbt_keys_are_unique`. Changed; `docs/api/psbt.md`.
- `99bbcef`: `test_parsing::test_psbt_derivations_have_fingerprints` (also global xpubs). Changed; `docs/api/psbt.md`.
- `52dc88d`: `test_parsing::test_psbt_partial_signatures_are_der`. Changed; `docs/api/psbt.md`.
- `8e708f5`: `test_regressions::test_pubkey_coordinates_are_below_the_field_size` (computes the points (1, sqrt(8)) and (cbrt(−6), 1); p ≡ 7 mod 9, so a cube root is `pow(a, (p + 2) // 9, p)`). Changed.
- `0242374`: `test_parsing::test_witness_flag_needs_a_witness` (Bitcoin and Liquid, `parse()` and `read_vout()`). Fixed (round-trip class, as S1's Liquid entry); `docs/api/transaction.md`.

S6 tests:

- `3a389aa`: the harness, `tests/tests/test_fuzz.py` (23 targets); `README.md` documents `EMBIT_FUZZ_ITERS` and `EMBIT_FUZZ_SEED`.
- `77287e1`: `test_bip39::test_mnemonic_and_passphrase_are_not_normalized` (fails if either string is NFKD-normalized, checked with mutants; runs on MicroPython: the strings are escapes, the `unicodedata` check is skipped there).
- `781fbde`: `test_regressions::test_detect_version_of_an_empty_path`. Fixed.
- `f9c37c5`: `test_parsing::test_spent_output_index_is_checked` (PSBTv0 and v2, indexes 0, 1 and 0xffffffff, every accessor) and `test_psbtview::test_merged_scope_replaces_a_short_previous_transaction`. Changed; `docs/api/psbt.md`.
- `9b14c33`: `test_bindings::test_ecdh_binding_has_argument_types` (skipped without the library). Fixed.
- The lint and typing commits change no behaviour and have no test; their differential checks are in their bodies. Only `392ccaf` and `86cdca0` have CHANGELOG entries (Changed: the Liquid namespaces).

Pinned citation sources (copies in [`sources/`](sources)): Bitcoin Core `bitcoin/bitcoin@4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`, BIPs `bitcoin/bips@9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`, SLIP-0039 `satoshilabs/slips@dea491772f32b78a75c1190f2102037f1964fa81`, Elements `ElementsProject/elements@3c40bb994720616841715448cb9957ada984c556`, `trezor/python-mnemonic@b57a5ad7`, `trezor/python-shamir-mnemonic@4c63da0a`, and libsecp256k1 in the repository's submodule at `d9560e0`. S6 added BIP39's text and python-mnemonic's `src/mnemonic/mnemonic.py` (42 files in all).

## Next steps, in order

1. **T5 part G: the last 7 mypy errors outside `liquid/`.** The user stopped S6 right before this.
   - `descriptor/arguments.py`: `KeyOrigin.__init__(..., derivation: list)` and `AllowedDerivation.check_derivation(self, derivation: list)` take `list[int]`.
   - `descriptor/arguments.py`: `KeyHash.parse_key(cls, k, *args, **kwargs)` overrides `Key.parse_key(cls, key, taproot=False)` with another parameter name. Planned: the first `# type: ignore[override]`, its reason on the line above (the public parameter name `k` stays; renaming it would change a public signature, constraint 2). Renaming is the alternative (section 7).
   - `slip39.py`: `groups: dict[int, list[Share]] = {}` in `ShareSet.recover()` (a local annotation, never evaluated).
   - `util/ctypes_secp256k1.py`: `secp256k1.ctx = ...` sets an attribute on the `CDLL`, which typeshed doesn't declare ("CDLL has no attribute ctx"), and every function default reads `_secp.ctx`. Options: a `# type: ignore[attr-defined]` with the reason (ctypes objects take attributes at runtime), or a module variable for the context (touches every default). `setattr()` with a constant name trips ruff's B010.
   - `util/ctypes_secp256k1.py`, `pedersen_blind_generator_blind_sum()`: `cast(p, c_void_p).value` is `int | None`; raising `ValueError` for `None` narrows both uses. Liquid/ZKP code: run the libsecp256k1 suite.
   - Then mypy outside `liquid/` is 0. Anything that isn't an annotation gets a differential check (Tools).
2. **T5 part H: the Liquid override and the CI step.**
   - `pyproject.toml`: `[[tool.mypy.overrides]]` with `module = ["embit.liquid", "embit.liquid.*"]` and `ignore_errors = true`, so `mypy src` reports nothing.
   - The `liquid/` count (≤ 134): 97 at `9b14c33`, measured without the override. Decide how the report measures it (e.g. the override removed in a scratch copy of `pyproject.toml`, `mypy --config-file`) and say so; S6's typing of the base classes made some Liquid errors appear and others go.
   - CI: a `mypy src` step in the lint job (mypy 1.19.1 is in `constraints-dev.txt`); then actionlint and `tools/verify_github_actions_pins.py --self-test`.
3. **T7, backend CI job and `test_backend_parity.py`.**
   - CI: `submodules: recursive`, `make -C secp256k1`, install `secp256k1/build/libsecp256k1_linux_x86_64.so` as `/usr/local/lib/libsecp256k1.so` and run `ldconfig`.
   - Skip helpers fail under `EMBIT_REQUIRE_BACKEND=1`. The 66 vector strict skips are documented deviations, not backend skips; decide how M10's "0 skips" treats them (count only backend skips, or run the job with `-k "not test_vectors"` plus a separate vector step) and say so in the report. `test_bindings` has 5 tests now (S6 added the ECDH binding check).
   - At `d9560e0`, `schnorrsig_sign(msg, sk)` without aux gives the same signature on both backends (both skip BIP340's aux masking), so parity tests can compare aux-less signatures. High-S DER signatures are refused at different points (parse on pure Python, verify on libsecp256k1). S5: include public keys with a coordinate ≥ p (both reject them now, `8e708f5`) and hybrid `06`/`07` keys (both reject them). S6: compare ECDH with and without a custom hash function (`py_secp256k1` has no `ecdh()`; derive the expected secret as `test_ecdh_binding_has_argument_types` does), and consider checking that every function `ctypes_secp256k1` configures got its argtypes (only `secp256k1_ecdh` hadn't, `9b14c33`).
4. **T8, coverage**: `branch = true`, `fail_under`. At `9b14c33` the M9 command gives 78.33% line and 75.92% with branches; 85% is likely not reached (the ctypes module caps the pure-Python job at about 90%).
5. **T9, `mpy-cross` CI step**: pin `mpy-cross==1.29.0.post2`; the manylinux1_x86_64 wheel's sha256 is `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`. pip takes `--hash` only in a requirements file. The local check is in [`mpy-cross.md`](mpy-cross.md).
6. **T10, "Errors and limits" in `docs/api/README.md`.**
   - The error contract, `compact.MAX_SIZE`/`read_size()`, and PSBTv2 counts bounded by it.
   - `MAX_MINISCRIPT_DEPTH` 16, `MAX_TAPTREE_DEPTH` 128, `base58.MAX_DECODE_LENGTH` 1000, `Multi.MAX_KEYS` 20 and `MultiA.MAX_KEYS` 999, `MAX_P2SH_SCRIPT_SIZE` 520, `MAX_P2WSH_SCRIPT_SIZE` 3600 and (S5) `MAX_TAPSCRIPT_SIZE` 329482, checked while parsing; miniscript numbers ≤ 2^31−1.
   - The BIP370/371 field rules, the control block bound, and (S5) the BIP174/371 rules now in `docs/api/psbt.md` (no key data, 32-byte Merkle root, unique keys, 4-byte fingerprint, DER partial signatures), public key coordinates below p, and the witness rule in `docs/api/transaction.md`.
   - S4: descriptor checksums (`check_checksum()`), and bech32 addresses limited to the HRPs of `embit.networks.NETWORKS`. `docs/api/descriptor/README.md` is an empty stub.
   - S6: an output index past `non_witness_utxo` raises `PSBTError` in the UTXO accessors (in `docs/api/psbt.md`); the Liquid modules' namespaces (CHANGELOG); `detect_version()` for an empty path (CHANGELOG).
   - The harness docstring describes the contract inline; once this section exists, it may point to it.
7. **T11 and the final report** (`HARDENING_PROMPT.md`, section 9): M1–M13 from a fresh clone. Decide what the branch carries upstream: this folder is committed on it.

## Decisions made (justify in the report)

### S1:

- Miniscript depth 16; MicroPython measurements are in the `2d989e9` body.
- Taptree depth 128 (consensus).
- A base58 cap of 1000 characters.
- Miniscript numbers ≤ 2^31−1.
- PSET outputs may omit amount and script.
- A SLIP39 group index ≥ the group count is accepted, as in the reference implementation.
- Uppercase bech32 is accepted (BIP173).

### S2 (more in `HARDENING_PROMPT.md` section 3 and the `↳` lines):

- `multi`/`multi_a` limits apply while parsing.
- Taproot leaves get the `wsh()` type checks.
- BIP389 lengths are checked in `tr()` only.
- PSBTv2 counts above `MAX_SIZE` raise.
- Fixed paths apply only to non-ranged descriptors.
- Derivation indexes must be ASCII digits.
- Uncompressed keys are rejected only in segwit contexts.
- The script size check measures the compiled script.
- `PSBT` reads the global transaction without witnesses; `PSET` keeps `LTransaction`.

### S3:

- User: no `tr()` cap.
- BIP370 required locktimes stay in `unknown` after validation, so serialization is unchanged.
- The control block upper bound (m ≤ 128) is enforced at PSBT parse time per BIP341 and consensus (`TAPROOT_CONTROL_MAX_SIZE`), although Core's PSBT parser checks only the 33 + 32m shape.
- Both BIP341 SigMsg mistakes are fixed in one commit, because vector 131 (SINGLE|ACP) needs both.
- Legacy `SIGHASH_SINGLE` without an output is deliberately _not_ aligned with Core.
- Core's `tx_valid.json` became a vector source although T6 doesn't list it. Core's `sighash.json` can't be used (random 32-bit hash types).

### S4:

- User: descriptor checksums are enforced by default (`456ad14`), checked only when a `#` is present, before parsing.
- `address_to_scriptpubkey()` accepts only the bech32 HRPs of `embit.networks.NETWORKS`; Liquid addresses go through `embit.liquid.addresses.addr_decode()`.
- Test-only commits use the `tests:` prefix and no CHANGELOG entry.
- `test_slip39.py`, `test_bip32.py` and `test_bip39.py` keep their copied vectors because MicroPython runs them; BIP32 and BIP39 files are not stored.
- Vector tests check every vector of each stored file; BIP341 control blocks are not tested; descriptor vectors use a conditional strict skip.
- The PSBT unchecked path signing P2PKH from a witness UTXO was recorded as a decision rather than changed.
- S5:
  - M5 (`84a4aec`): a running lower bound on the script size, counted per fragment and wrapper (`OPS_SIZE`, `NEXT_OPS_SIZE`) and per argument (`len(arg)`), shared through a private `_ScriptSize` passed as the new optional `size=` keyword. It leaves out what isn't known while parsing (OP_VERIFY from `v:`, a second byte of n in `multi()`, uncompressed keys), so it never rejects a script that fits; the exact check on the compiled script runs after the type checks (`Descriptor.__init__` as before; `TapLeaf.read_from()` for leaves). Compiling before `verify()` raised `IndexError` for `multi_a(1)` (the first version of the change did; `test_taproot_leaves_are_type_checked` caught it). `sh()` gets its 520-byte bound while parsing too. Bare `Miniscript.read_from()` stays unlimited. The Tapscript limit applies on the parse path only.
  - Group B (`3a2ee3b`) also covers the compressed `PSBT_IN_NON_WITNESS_UTXO`, which kept the last copy; the fields compressed parsing drops are not checked (documented).
  - Group C (`99bbcef`): both derivation length errors say "Invalid derivation path length".
  - Group D (`52dc88d`): a port of Core's `IsValidSignatureEncoding()` and `IsDefinedHashtypeSignature()` instead of `ec.Signature.parse()`, so high S parses on both backends, as in Core's PSBT parser (no LOW_S flag). Verified against a literal translation on 336,580 inputs.
  - Defects the harness found while T2 was prepared got their own fix commits first (`8e708f5`, `0242374`); the harness commit comes after.
  - `8e708f5` is under Changed (stricter parsing of malformed input), `0242374` under Fixed (round-trip class, like S1's Liquid entry). `0242374` fixes Bitcoin and Liquid together (same rule, Core and Elements cited), like `088e0ef`.
  - Messages for the new checks follow the existing "Invalid … key" and "Duplicated …" patterns; `0242374` uses Core's own "Superfluous witness record".
  - User, after S5: this folder (with `HARDENING_PROMPT.md`) is committed on the branch, which replaces constraint 6's "Do not commit HARDENING_PROMPT.md"; the local README section moved here; the citation sources are copied here.

### S6:

- User: no `Co-authored-by` trailer; the Liquid re-exports (option 1, redundant aliases); fold `dab3db7` into `77ccc97`; stop before T5 part H; every script used for checks lives in this folder.
- Lint and typing commits change no behaviour and get no test and no CHANGELOG entry, like T1's black commit; each body names its differential check. A namespace change callers can see (the Liquid modules) gets a Changed entry.
- Re-exports are marked with redundant aliases (`X as X`), as `misc.py` already did for `urandom`, not with `__all__`, which would change what `import *` gives.
- `raise ... from None` inside `except` blocks in `src`: MicroPython v1.29 prints "Warning: exception chaining not supported" for any other cause where `MICROPY_WARNINGS` is on (`py/vm.c`, `MP_BC_RAISE_FROM`). S1's `from e` in `psbt.py` (`bd639f7`) changed too.
- B905 is ignored project-wide (MicroPython's `zip()` takes no keyword arguments, checked on the unix port); the backend's F403 moved from an inline file-level `noqa` to `per-file-ignores`, with its reason.
- `embit.misc` tests `if not TYPE_CHECKING and sys.implementation.name == "micropython":` with `TYPE_CHECKING = False` defined there: no `typing` import, and mypy checks the CPython branch. The operand order matters (mypy's reachability evaluates `and` from the left). The Liquid modules keep their own MicroPython test; part H's override covers them.
- Untyped values a function returns go through typed locals (`res = stream.write(...)  # type: int`), not through parameter annotations or casts: no signature changes. Variables are typed with `# type:` comments, never annotations: f469-disco freezes embit with the mpy-cross of MicroPython 1.12, which can't parse `x: T = v`, `self.x: T = v` or `NAME: T`.
- `HDKey.key` is `ec.PrivateKey | ec.PublicKey`, narrowed with `isinstance` (section 7 item).
- Defects found by the type review got their own fix commits before the typing commit of the same file (`781fbde`, `f9c37c5`, `9b14c33`). The output index check raises `PSBTError` in the accessors and leaves parsing as it is; Core's rejection while parsing is a section 7 decision.
- `_output_total` starts at 0 (`_output_digests` marks the output pass as done), and `_verify_inputs()` refuses missing facts instead of iterating over a default (fail closed).

## Decisions needed (report; ask the user when one blocks work)

- The `HARDENING_PROMPT.md` section 7 items: BIP39 NFKD; the submodule URL check in `package-content-verification.yml:49`; witness versions 2–16 in `address_to_scriptpubkey` (BIP350's vectors pin it with strict skips; Core also accepts P2A).
- Uppercase `H` as a hardened marker (accepted on purpose, `aaa2ac7`; BIP380 lists it as invalid; strict skip in `test_vectors_descriptor.py`).
- `sh`/`wsh` multipath strictness against BIP389.
- No miniscript sanity checks (Core `IsSane()`).
- `231b954` changed the address of non-ranged descriptors with a fixed path after an xpub.
- A ranged descriptor's `script_pubkey()` is a template built from the keys as written.
- Depth 16, and taptree depth 128 against the MicroPython stack.
- Unsupported descriptor forms (the `REJECTED` table in `test_vectors_descriptor.py`).
- S3: legacy `SIGHASH_SINGLE` without an output (`00…01` against Core's `uint256::ONE`; recommend raising `TransactionError`, never match Core); PSBTv2 nLockTime ignores BIP370's required lock times (8 strict skips); `PrivateKey.taproot_tweak()` returns the even-Y form; SLIP39 extendable backups; BIP340 messages that aren't 32 bytes; high-S signatures rejected (LOW_S); `InputScope(unknown={...})` with a non-empty dict raises "Duplicated key".
- S4: `PSBT.sign_with(..., verify_utxos=False)` and `PSBTView.sign_with(...)` sign a P2PKH input whose only UTXO data is a `witness_utxo` (recommend refusing on the unchecked path too); `PrivateKey.schnorr_sign()` without aux skips BIP340's aux masking on both backends; a PSBTv2 round trip adds `PSBT_IN_SEQUENCE = 0xffffffff` (minor).
- S5 (details in `HARDENING_PROMPT.md` section 7):
  - Liquid PSET Elements fields (`0xfc`) accept duplicates; 250 of 1,298 single-duplicate variants still parse. Recommend rejecting them like the Bitcoin fields.
  - Compressed parsing drops partial signatures and final scripts unchecked (encoding, duplicates). Harmless; documented in `docs/api/psbt.md`. Option: check them anyway.
  - `PSBT_OUT_TAP_TREE` is kept unvalidated as an unknown field; Core validates it.
  - The Tapscript size limit applies when leaves are parsed, not to `TapLeaf` objects built in code. Recommend keeping it.
- S6 (details in `HARDENING_PROMPT.md` section 7):
  - Core rejects a PSBT whose `non_witness_utxo` doesn't match the outpoint (txid or index) while parsing; embit checks it in `verify()` and, since `f9c37c5`, in the UTXO accessors. Reject while parsing, as Core does, or keep it.
  - `KeyHash.parse_key()` keeps its parameter name `k` (with the planned `# type: ignore[override]`) or is renamed to `key` (a signature change).
  - `HDKey` judges a key by its class (`isinstance`) where it used `is_private`; the same for every key embit creates.
  - `misc.TYPE_CHECKING` is a new module attribute: a flag for type checkers, not API, so no CHANGELOG entry.
- The M5 result for `tr()` (decided: no cap; report as not reached).
- Whether this folder goes upstream with the branch (T11).

## Sources

[`sources/README.md`](sources/README.md) maps every file to its upstream URL at the pinned commit; `cd hardening-notes/sources && shasum -a 256 -c SHA256SUMS` checks all 40. The repository's test vectors are separate, under `tests/tests/data/vectors/` (with their own `README.md`).

## Tools

Run everything from the repository root.

- [`gate.sh`](gate.sh): `bash hardening-notes/gate.sh`. black 26.3.1 (from `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py315`), `mpy-cross` on the changed `src` files, and pytest on 3.10, 3.13 and 3.15 (`/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py310`, `py313`, `py315`) in parallel. It would ignore `tests/tests/test_fuzz.py` while untracked; the harness is committed since `3a389aa`, so the gate runs it.
- Fuzzing (`tools/`; they import the stdlib `unittest` before `tests.test_fuzz`, because `tests/unittest.py` would shadow it):
  - `fuzzdrive.py ITERS [SEED] [targets…]`: every target, timings and failures. It truncates long inputs; re-run `test_fuzz.run_target()` (as `scratch/s5-probes/capture.py` does) to get one in full.
  - `minimize.py TARGET HEX_OR_REPR`: greedy minimization of a failing input.
  - `fuzzstats.py ITERS [targets…]`: acceptance rate per target. `linecov.py coverage.json`: line coverage from a JSON report.
- Descriptors (`tools/`): `descvec.py <bips dir>` writes `hardening-notes/embit-vectors/desc.json`; `desceval.py`; `prof_desc.py` (the M5 timings).
- PSBT differential check (`tools/`): `git worktree add --detach hardening-notes/embit-hardening/head <previous commit>`; `diffcheck.py hardening-notes/embit-hardening/head/src <out>` against `diffcheck.py src <out>` (every PSBT and PSET in the tests and vector files); `gen_mutants.py 3000` (writes `hardening-notes/embit-hardening/mutants.pkl`), then `eval_mutants.py <src> <out>` for both trees; explain differences with `scratch/whyerr.py <src> <line>`. Afterwards `git worktree remove --force hardening-notes/embit-hardening/head && git worktree prune`. Move the worktree forward with `git -C hardening-notes/embit-hardening/head checkout -q --detach <commit>`. `psbtvec.py` checks the BIP174/370/371 PSBTs.
- `scratch/` (they read `hardening-notes/embit-vectors/dl/...`, write `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s4` or `s5`, or take paths):
  - S3: `bip340eval.py`, `bip341eval.py`, `txvalid_eval.py`, `txvalid_wpkh.py`, `highs.py`, `whyerr.py`, `psbt_field_probe.py` (all 11 probes print "rejected" now).
  - S4: `bech32eval.py`, `psbtcases.py` (import with `PYTHONPATH=hardening-notes/scratch`), `addr_gen.py N` + `addr_eval.py <out>`, `desc_gen.py N` + `desc_eval.py <out>` (the address and descriptor differential checks; run the eval in both trees and compare line by line).
  - S5: `size_exact.py [mutants.pkl]` and `size_fragments.py` (running miniscript count against the compiled size); `size_boundary.py` (accept/reject at limit − 1 … limit + 2; run in both trees); `mutate_size_check.py` (the M5 test with the bound broken in four ways; not named `*_test.py`, so pytest never collects it); `dup_mutants.py`, `trunc_mutants.py`, `sig_mutants.py` (`<src> <out>`: every test and vector PSBT/PSET with each pair duplicated, each value truncated to 0–3 bytes, each input value mutated); `partial_sig_check.py` (`psbt._check_partial_sig()` against a literal translation of Core); `tx_mutants.py gen N` then `tx_mutants.py eval <src> <out>`.
  - `scratch/s5-probes/`: `mp_depth.py` (MicroPython stack depth; `MICROPYPATH=<tree>/src:hardening-notes/scratch/s5-probes/mpshim`), `mpshim/` (embit's pure-Python secp256k1 as a top-level module, with `_reverse64` rewritten without step slices, and an `hmac` stub, for the stock unix port), `dup_probe.py`, `xp_probe.py`, `hybrid_probe.py`, `key_diff.py <src> <out.pkl>`, `capture.py`.
  - S6 (`scratch/s6/`; data in `hardening-notes/embit-hardening/s6`): `desc_eval_script.py OUT` (as `desc_eval.py`, plus the script of each parsed descriptor; run `desc_gen.py N` first); `utxo_gen.py N` (the harness's PSBT corpus plus N mutants, `s6/utxo_corpus.pkl`), then `utxo_eval.py OUT` (`utxo`, `script_pubkey`, `is_taproot`, `PSBT.utxo(i)`, both `fee()` paths) and `view_eval.py OUT` (PSBTView `fee()` both ways, `verify()`, `sighash(0)`, `sign_with()` both ways). Run each in both trees (`PYTHONPATH=<tree>/src`) and `cmp` the outputs.
  - `scratch/s6/probes/`: MicroPython, annotation and mypy probes; each docstring says how to run it (the MicroPython ones from outside the repository root).
- Namespaces and docstring-only changes (`tools/`, S6): `PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/tools/nsdump.py OUT.json` in both trees, then `nsdiff.py BEFORE.json AFTER.json` (the public names of every embit module: gone, new, rebound); `astsame.py REV FILE...` (is each file's AST, docstrings removed, the same at REV and in the working tree?).
- "Fails without the fix": `PYTHONPATH=hardening-notes/embit-hardening/head/src .venv/bin/python -m pytest -q --no-cov -p no:cacheprovider <tests>` with the worktree at the previous commit. `PYTHONPATH` takes precedence over the editable install. If the new test imports a new name, the module fails to import there; show the behaviour with a scratch script too.
- Mutation checks: copy `src` to `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s5/mut`, remove one condition with a small Python replace, run the test with `PYTHONPATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s5/mut`; or monkeypatch and run the `TestCase` with the stdlib runner.
- M13: `.venv/bin/python -m build --sdist --wheel --no-isolation --outdir hardening-notes/embit-hardening/dist && .venv/bin/python tools/verify_package_artifacts.py --dist-dir hardening-notes/embit-hardening/dist` (the repository's `tools/`, not this folder's).

## Environment

Prerequisites (the versions S5 used): uv 0.13.9, which provides Python 3.10.22 and 3.13.18; Homebrew's Python 3.15.2 at `/opt/homebrew/bin/python3.15`; Apple clang 21 and make for libsecp256k1 and MicroPython; git and curl; the repository's `.venv` (see State).

`hardening-notes/embit-hardening/` and `hardening-notes/embit-vectors/` are git-ignored and not part of the commits. Recreate them if missing from the repository root (S5 ran exactly this; the quiet flags hide setuptools' license warnings):

```sh
mkdir -p hardening-notes/embit-hardening/mpy-out hardening-notes/embit-hardening/s4 hardening-notes/embit-hardening/s5 hardening-notes/embit-hardening/s6
for v in 3.10 3.13; do d=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py${v/./}; uv venv -q --python $v $d && uv pip install -q --python $d/bin/python pip && $d/bin/python -m pip install -q --require-hashes -r constraints-dev.txt && $d/bin/python -m pip install -q --no-deps -e .; done
d=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py315; uv venv -q --python /opt/homebrew/bin/python3.15 $d && uv pip install -q --python $d/bin/python pip && $d/bin/python -m pip install -q --require-hashes -r constraints-dev.txt && $d/bin/python -m pip install -q --no-deps -e .
uv venv -q --python 3.13 hardening-notes/embit-hardening/tools && uv pip install -q --python hardening-notes/embit-hardening/tools/bin/python pip
echo 'mpy-cross==1.29.0.post2 --hash=sha256:bc050b78286ad81827b97e0081ca3b28159a3abfc417d2d6171a242e7ef34374' > hardening-notes/embit-hardening/mpy-cross-mac.txt
hardening-notes/embit-hardening/tools/bin/python -m pip install -q --require-hashes --no-deps -r hardening-notes/embit-hardening/mpy-cross-mac.txt
make -C secp256k1 && mkdir -p hardening-notes/embit-hardening/secp-lib && cp secp256k1/build/libsecp256k1_darwin_arm64.dylib hardening-notes/embit-hardening/secp-lib/libsecp256k1.dylib
mkdir -p hardening-notes/embit-vectors && cp -R hardening-notes/sources hardening-notes/embit-vectors/dl && .venv/bin/python hardening-notes/tools/descvec.py hardening-notes/embit-vectors/dl/bitcoin-bips
```

- The repo `.venv` is Python 3.13.18 (see State); use it for ruff, mypy, build and the scratch scripts, and never recreate it.
- The ctypes backend: `DYLD_LIBRARY_PATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/secp-lib` (plus `EMBIT_REQUIRE_BACKEND=1`).
- MicroPython v1.29.0 unix port (S5 rebuilt it in a few minutes): `cd hardening-notes/embit-hardening && git clone -q --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git && cd micropython && make -s -C mpy-cross -j8 && cd ports/unix && make -s submodules && make -s -j8 MICROPY_PY_FFI=0 && make -s -j8 MICROPY_PY_FFI=0 BUILD=build-stack32k CFLAGS_EXTRA="-DUNIX_STACK_MULTIPLIER=4/5"`. The stack is `40000 * UNIX_STACK_MULTIPLIER` bytes: 80 KB by default on 64-bit, 32 KB with 4/5, about what STM32's 16 KB means on a 32-bit device. embit needs `scratch/s5-probes/mpshim` on `MICROPYPATH`.
- actionlint 1.7.12, for the CI tasks (T4, T7, T9), checked against the sha256 published with the release: `cd hardening-notes/embit-hardening && curl -sSfLO https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz && echo "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f  actionlint_1.7.12_darwin_arm64.tar.gz" | shasum -a 256 -c && tar xzf actionlint_1.7.12_darwin_arm64.tar.gz actionlint`. Run `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/actionlint` from the repository root; it reports nothing at `9be1aef` (S5 ran this recipe). The linux_amd64 tarball's sha256 is `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8`.

## Working conventions

- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core, Elements, the BIP or libsecp256k1 at a pinned commit, quoting the exact text. DO NOT add the trailer `Co-authored-by: ...`.
- If a vector or the fuzz harness exposes a bug, commit the fix first (with its own regression test and CHANGELOG entry), then the tests or harness commit.
- **After every commit, ask the user with the ask_user tool whether to stop (and update the notes) or continue.**
- **This folder is versioned on the branch.** Notes changes (this file, `HARDENING_PROMPT.md`, tools, scratch scripts, drafts) go in their own commit, `hardening-notes: <imperative summary>`, never inside a fix or tests commit, and a fix commit never touches this folder. Commit the notes when a session stops. The pre-commit hook runs black on staged Python files, here too: format scripts with `black` before committing them.
- CHANGELOG: stricter parsing goes under `### Changed`; wrong results (including values that don't round-trip) under `### Fixed`; new public names under `### Added`. There are two `### Fixed` headings (`[Unreleased]` and 0.8.1), so anchor edits on the preceding line. Test-only and notes commits have no entry.
- Stage by path (`git add <files>`), never `git add -A` or a blind `git add -u` (it would mix notes changes into a code commit). Check `rtk proxy git diff --cached --name-only` before every commit.
- **Write the commit message file and run `git commit` sequentially, never as parallel tool calls.** Keep drafts in `drafts/` or outside the repository; delete drafts once they are committed.
- Use `rtk proxy git …` whenever git output is read by a program. rtk reformats git output.
- `rtk grep` silently prints nothing for patterns with `|` alternation; use the grep tool or `/usr/bin/grep -E`.
- pytest collects module-level functions named `test_*` in test files; name helpers otherwise. Import only functions and constants from other test modules (the harness imports `vectors`, `load_json`, `LISTS`, `ROOT` and the loaded vector sets), never `TestCase` classes.
- Parallel `edit` and `view` calls on one file can race; re-read with a separate call. An `edit` whose `old_str` is an anchor line removes that line unless `new_str` repeats it.
- Never chain `git stash push`/`pop` after a command that can fail, and never pop without confirming the push created a stash. Use the worktree + `PYTHONPATH` method instead.
- Modules imported by `tests/tests/__init__.py` also run under the MicroPython unittest shim (`tests/unittest.py`): use only its assert methods (no `assertLessEqual`), avoid `bytes.hex()`, guard CPython-only imports. `test_fuzz.py` and `test_vectors_*.py` are CPython-only.
- Vector tests: one `subTest` per vector; strict skips; a count check that every vector of a file was read.
- For parser and sighash changes, run a differential check (the PSBT tools, the S4/S5 scratch scripts) and explain every difference.
- A compile before `verify()` can raise on invalid miniscript (`multi_a(1)`); exact size checks belong after the type checks.
- `.git-blame-ignore-revs` lists `6d208d2`. Update it if history is ever rewritten before that commit.
- S6: when a fix changes the exception an accessor raises, grep `src` for handlers of the old type (`except IndexError`): PSBTView's scan relied on one (the regression folded into `f9c37c5`). For a change to PSBT accessors, run the PSBTView differential (`scratch/s6/view_eval.py`) as well as the PSBT one.
- `ruff check` exits 1 when it reports anything: don't chain `&&` after it when the command must go on.
- mypy and MicroPython, run from the repository root, see the libsecp256k1 `secp256k1/` directory as a namespace package: mypy typed `import secp256k1` as an empty module, and the MicroPython probes must run from another directory.
- Annotations: on locals and on `self.x` inside functions they are never evaluated; in signatures and class bodies CPython 3.10 to 3.13 evaluates them (builtin generics and `X | None` are fine; MicroPython ignores them); quote anything else. No `typing` import at runtime.
- Rewrite history only when the user asks: rebuild the commits in the scratch worktree (cherry-pick, `commit --amend -F`), check that the new tip's tree equals the old one and that the suite passes at each rewritten commit, then move the branch with `git update-ref <ref> <new> <old>`. No stash; the user's uncommitted edits stay untouched.
