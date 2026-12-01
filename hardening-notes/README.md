# embit hardening notes

Everything needed to continue and finish the embit hardening task lives in this
folder; nothing outside the repository is needed. Start here.

- [`HARDENING_PROMPT.md`](HARDENING_PROMPT.md): the task. The original prompt
  plus per-item status (`↳` lines) with commit evidence, last updated at the end
  of session 5 (S5). Sections 3 and 4 hold the defect tables and the metrics;
  section 9 describes the final report.
- This file: the current state, next steps, decisions, tools, environment and
  working conventions (the "continuation notes").
- [`mpy-cross.md`](mpy-cross.md): how to run the M11 MicroPython syntax check.
- [`gate.sh`](gate.sh): the pre-commit gate.
- [`tools/`](tools): fuzz drivers and differential-check tools.
- [`scratch/`](scratch): one-off check scripts from sessions 3 to 5, and
  [`scratch/s5-probes/`](scratch/s5-probes) (MicroPython stack probe and shim).
- [`drafts/`](drafts): the T2 commit message draft and T2's README paragraph.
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

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`. Branch `hardening/hardening-robustness-new`, created from `master` (`2b375a3`). Branch has been pushed.
  - Code: 55 commits up to `0242374` (S1 25, S2 9, S3 5, S4 9, S5 7). After them come the notes commits (`hardening-notes: ...`), which change only this folder.
  - For the report, use `git log --oneline master..HEAD -- . ':!hardening-notes'` to list the code commits. `master` is an older branch (`2b375a3`).
- Working tree: clean except `tests/tests/test_fuzz.py` (untracked), the fuzz harness, ready to commit as T2 (next step 1). Its S5 changes: seeds from every stored vector set, default 3000 mutants per target, a real checksum on the descriptor seed, guards in `_tx_parts()` and `_pubkeys()` for seeds that don't parse.
- `README.md` matches the branch: the user's local `mpy-cross` section moved to [`mpy-cross.md`](mpy-cross.md). T2's README paragraph is in [`drafts/t2-readme-paragraph.md`](drafts/t2-readme-paragraph.md).
- The stashes belong to the user; leave them alone. Do not even try to read or inspect them.
- No extra worktrees.
- The repo `.venv` is Python 3.13.18 (it was 3.15.2 until S4; it was recreated outside this task), with the pinned tools black 26.3.1, ruff 0.15.11, mypy 1.19.1, pytest 9.0.3, coverage 7.13.5, build 1.2.2.post1. Never recreate it. Under 3.13 its black prints a py314-target warning, so the gate takes black from the `hardening-notes/embit-hardening/py315` venv.
- Measured at `0242374`:
  - Gate: 248 passed, 83 skipped, 453 subtests on 3.10, 3.13 and 3.15 (17 skips are ctypes backend tests, 66 are documented vector strict skips).
  - libsecp256k1 (`DYLD_LIBRARY_PATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/secp-lib EMBIT_REQUIRE_BACKEND=1`): 265 passed, 66 skipped (only the vector strict skips), 453 subtests.
  - M12, `pytest tests/tests/test_vectors_*.py`: 21 passed, 66 skipped, 453 subtests on both backends.
  - Harness (uncommitted, S5 state): M2 `pytest tests/tests/test_fuzz.py` with coverage on, as in CI: 23 passed in 14.4 s (3.10), 11.4 s (3.13), 7.4 s (3.15). `tools/fuzzdrive.py 20000` with seeds 1, 2, 3: no failure (49 s, 43 s, 44 s). M3 `EMBIT_FUZZ_ITERS=200000 pytest tests/tests/test_fuzz.py`: 23 passed in 431 s on 3.15, no input over 1 s.
  - black clean; `mpy-cross` compiles 49 of 49 files.
  - ruff 220 (F405 136, E501 23, B007 22, F401 13, E741 9, F403 4, B905 3, E713 3, E731 2, F841 2, B904 1, E401 1, E721 1), unchanged since S1.
  - mypy 255 (118 in `liquid/`, 137 outside), unchanged since S2.
  - Coverage 77.56% line (5015/6466, `liquid/` omitted, `test_fuzz.py` excluded): bip32 84.38, compact 93.02, ec 94.18, psbt 92.36, psbtview 89.83, script 91.39, transaction 95.94, bech32 98.86, base58 100, bip39 98.82; descriptor/arguments 90.64, base 58.33, checksum 98.18, descriptor 81.32, miniscript 77.30, taptree 86.29.
  - M13: build and `verify_package_artifacts.py --dist-dir hardening-notes/embit-hardening/dist` pass; no test or vector file in the wheel or sdist.
  - MicroPython v1.29.0 unix port, `and_v` chain with the depth limit lifted (`scratch/s5-probes/mp_depth.py`): parsing survives 25 levels on the 32 KB stack (22 before `84a4aec`) and 68 on 80 KB (61); `Descriptor.from_string()` 20 and 57, unchanged.
- Constraints checked at `0242374`: the `secp256k1/secp256k1-zkp` gitlink is `d9560e0`; `.gitmodules`, `RELEASING.md` and the release workflows untouched (`git diff master..HEAD` shows only `ci.yml`, S1's black step, outside this folder); in `src` and `tests`, no added line matches `# noqa`, `type: ignore` or `pragma: no cover` (S1's narrowed `# ruff: noqa: F403` is the only `noqa` change).
- User decisions in S5: none during the session (it asked after every commit and the user continued until stopping after `0242374`). After it: keep this folder, `HARDENING_PROMPT.md` included, committed on the branch; move the local README section here; copy the citation sources here.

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
```

S5 tests:

- `84a4aec`: `test_parsing::test_script_size_is_bounded_while_parsing` (limit, limit + 1 and 4 × limit for `sh()`, `wsh()`, `sh(wsh())` and a Taproot leaf, with `stream.tell()` showing where parsing stopped; and the running count of every fragment and wrapper against its compiled size). CHANGELOG: Added (`MAX_TAPSCRIPT_SIZE`) and Changed.
- `bec3162`: `test_taproot::test_taproot_internal_key_and_merkle_root_fields`. Changed; `docs/api/psbt.md`.
- `3a2ee3b`: `test_parsing::test_psbt_keys_are_unique`. Changed; `docs/api/psbt.md`.
- `99bbcef`: `test_parsing::test_psbt_derivations_have_fingerprints` (also global xpubs). Changed; `docs/api/psbt.md`.
- `52dc88d`: `test_parsing::test_psbt_partial_signatures_are_der`. Changed; `docs/api/psbt.md`.
- `8e708f5`: `test_regressions::test_pubkey_coordinates_are_below_the_field_size` (computes the points (1, sqrt(8)) and (cbrt(−6), 1); p ≡ 7 mod 9, so a cube root is `pow(a, (p + 2) // 9, p)`). Changed.
- `0242374`: `test_parsing::test_witness_flag_needs_a_witness` (Bitcoin and Liquid, `parse()` and `read_vout()`). Fixed (round-trip class, as S1's Liquid entry); `docs/api/transaction.md`.

Pinned citation sources (copies in [`sources/`](sources)): Bitcoin Core `bitcoin/bitcoin@4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`, BIPs `bitcoin/bips@9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`, SLIP-0039 `satoshilabs/slips@dea491772f32b78a75c1190f2102037f1964fa81`, Elements `ElementsProject/elements@3c40bb994720616841715448cb9957ada984c556`, `trezor/python-mnemonic@b57a5ad7`, `trezor/python-shamir-mnemonic@4c63da0a`, and libsecp256k1 in the repository's submodule at `d9560e0`.

## Next steps, in order

1. **T2, commit the fuzz harness.** Everything is ready; the long runs are clean at `0242374` (see State).
   - Run `pytest tests/tests/test_fuzz.py` on one Python to confirm it still passes at HEAD.
   - Insert [`drafts/t2-readme-paragraph.md`](drafts/t2-readme-paragraph.md) (10 lines, starting with an empty line) into the repository's `README.md` right after the `pytest` block of "Run the CPython test suite (the same command used in CI)". `README.md` has no local changes any more, so stage it normally.
   - `git add tests/tests/test_fuzz.py README.md` (the harness is new: add it by name). From then on the gate runs the harness too.
   - Commit message: [`drafts/msg-t2-draft.txt`](drafts/msg-t2-draft.txt). Fill in HEAD, recheck the list of defects it found, remove the DRAFT paragraph. Test-only commit: no CHANGELOG entry (S4 convention).
2. **Section 7 NFKD pin test**: the NFC and NFD forms of a non-ASCII passphrase give different seeds in `bip39.mnemonic_to_seed`.
3. **T4, ruff (220).**
   - Make the star imports in `liquid/pset.py` (84), `liquid/psetview.py` (32) and `liquid/transaction.py` (24) explicit.
   - Fix E501 (23), B007 (22), F401 (13, check re-exports), E741 (9), E713, E731, F841, B904 (`raise … from` compiles with `mpy-cross` 1.29), E401 and E721.
   - Ignore B905 globally; `per-file-ignores` only for `util/secp256k1.py`.
   - Add ruff to the CI `lint` job and delete the TODO. Keep `ruff check src`: this folder's scripts are not product code.
4. **T5, mypy (255).**
   - First `MAX_KEYS: int | None = None` in `Miniscript` (`miniscript.py`), then `mpy-cross`.
   - Target: 0 outside `liquid/`, `liquid/` ≤ 134 through an override, and a CI step. At most 15 new `# type: ignore`, each with its code and a reason.
5. **T7, backend CI job and `test_backend_parity.py`.**
   - CI: `submodules: recursive`, `make -C secp256k1`, install `secp256k1/build/libsecp256k1_linux_x86_64.so` as `/usr/local/lib/libsecp256k1.so` and run `ldconfig`.
   - Skip helpers fail under `EMBIT_REQUIRE_BACKEND=1`. The 66 vector strict skips are documented deviations, not backend skips; decide how M10's "0 skips" treats them (count only backend skips, or run the job with `-k "not test_vectors"` plus a separate vector step) and say so in the report.
   - At `d9560e0`, `schnorrsig_sign(msg, sk)` without aux gives the same signature on both backends (both skip BIP340's aux masking), so parity tests can compare aux-less signatures. High-S DER signatures are refused at different points (parse on pure Python, verify on libsecp256k1). S5: include public keys with a coordinate ≥ p (both reject them now, `8e708f5`) and hybrid `06`/`07` keys (both reject them).
6. **T8, coverage**: `branch = true`, `fail_under`. Now 77.56%; 85% is likely not reached (the ctypes module caps the pure-Python job at about 90%).
7. **T9, `mpy-cross` CI step**: pin `mpy-cross==1.29.0.post2`; the manylinux1_x86_64 wheel's sha256 is `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`. pip takes `--hash` only in a requirements file. The local check is in [`mpy-cross.md`](mpy-cross.md).
8. **T10, "Errors and limits" in `docs/api/README.md`.**
   - The error contract, `compact.MAX_SIZE`/`read_size()`, and PSBTv2 counts bounded by it.
   - `MAX_MINISCRIPT_DEPTH` 16, `MAX_TAPTREE_DEPTH` 128, `base58.MAX_DECODE_LENGTH` 1000, `Multi.MAX_KEYS` 20 and `MultiA.MAX_KEYS` 999, `MAX_P2SH_SCRIPT_SIZE` 520, `MAX_P2WSH_SCRIPT_SIZE` 3600 and (S5) `MAX_TAPSCRIPT_SIZE` 329482, checked while parsing; miniscript numbers ≤ 2^31−1.
   - The BIP370/371 field rules, the control block bound, and (S5) the BIP174/371 rules now in `docs/api/psbt.md` (no key data, 32-byte Merkle root, unique keys, 4-byte fingerprint, DER partial signatures), public key coordinates below p, and the witness rule in `docs/api/transaction.md`.
   - S4: descriptor checksums (`check_checksum()`), and bech32 addresses limited to the HRPs of `embit.networks.NETWORKS`. `docs/api/descriptor/README.md` is an empty stub.
   - The harness docstring describes the contract inline; once this section exists, it may point to it.
9. **T11 and the final report** (`HARDENING_PROMPT.md`, section 9): M1–M13 from a fresh clone. Decide what the branch carries upstream: this folder is committed on it.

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
- The M5 result for `tr()` (decided: no cap; report as not reached).
- Whether this folder goes upstream with the branch (T11).

## Sources

[`sources/README.md`](sources/README.md) maps every file to its upstream URL at the pinned commit; `cd hardening-notes/sources && shasum -a 256 -c SHA256SUMS` checks all 40. The repository's test vectors are separate, under `tests/tests/data/vectors/` (with their own `README.md`).

## Tools

Run everything from the repository root.

- [`gate.sh`](gate.sh): `bash hardening-notes/gate.sh`. black 26.3.1 (from `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py315`), `mpy-cross` on the changed `src` files, and pytest on 3.10, 3.13 and 3.15 (`/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py310`, `py313`, `py315`) in parallel. It ignores `tests/tests/test_fuzz.py` while that file is untracked; once it is staged or committed, the gate runs it.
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
- "Fails without the fix": `PYTHONPATH=hardening-notes/embit-hardening/head/src .venv/bin/python -m pytest -q --no-cov -p no:cacheprovider <tests>` with the worktree at the previous commit. `PYTHONPATH` takes precedence over the editable install. If the new test imports a new name, the module fails to import there; show the behaviour with a scratch script too.
- Mutation checks: copy `src` to `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s5/mut`, remove one condition with a small Python replace, run the test with `PYTHONPATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s5/mut`; or monkeypatch and run the `TestCase` with the stdlib runner.
- M13: `.venv/bin/python -m build --sdist --wheel --no-isolation --outdir hardening-notes/embit-hardening/dist && .venv/bin/python tools/verify_package_artifacts.py --dist-dir hardening-notes/embit-hardening/dist` (the repository's `tools/`, not this folder's).

## Environment

Prerequisites (the versions S5 used): uv 0.13.9, which provides Python 3.10.22 and 3.13.18; Homebrew's Python 3.15.2 at `/opt/homebrew/bin/python3.15`; Apple clang 21 and make for libsecp256k1 and MicroPython; git and curl; the repository's `.venv` (see State).

`hardening-notes/embit-hardening/` and `hardening-notes/embit-vectors/` are git-ignored and not part of the commits. Recreate them if missing from the repository root (S5 ran exactly this; the quiet flags hide setuptools' license warnings):

```sh
mkdir -p hardening-notes/embit-hardening/mpy-out hardening-notes/embit-hardening/s4 hardening-notes/embit-hardening/s5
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

- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core, Elements, the BIP or libsecp256k1 at a pinned commit, quoting the exact text. Add the trailer `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.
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
