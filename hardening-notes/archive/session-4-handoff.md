# embit hardening: continuation notes (end of session 4, 2026-11-26)

The task is `HARDENING_PROMPT.md` in the repo root: the original prompt plus per-item status (`↳` lines) with commit evidence, updated at the end of S4. It is untracked and must never be committed. Read it first, then this file.

This file replaces the session 3 notes (`/Users/anton.yurovskykh/.copilot/session-state/16386830-39e7-4a0c-8867-fef6cfff8493/files/handoff.md`). Everything from them that still matters is repeated here. This folder is self-contained: the gate, tools, scratch scripts, all vector and citation sources, and the S4 commit message drafts (`commit-messages/`) are here.

## Resume prompt (paste into the next run)

> Continue the embit hardening task in `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit` on branch `hardening/hardening-robustness-new`. First read `HARDENING_PROMPT.md` (repo root; untracked, never commit it) and `/Users/anton.yurovskykh/.copilot/session-state/b20c30bd-b8cb-4c01-b3b5-04d19125440e/files/handoff.md`. Recreate `/tmp/embit-hardening` and `/tmp/embit-vectors` if they are gone, check that the gate is green, then work through "Next steps" in order. The rules are unchanged: one defect per commit, each with its regression test, CHANGELOG entry and Core/BIP citation; run the gate before every commit; don't push. After every commit ask user if we should stop and update the `HARDENING_PROMPT.md` or continue. When you stop, update the ↳ annotations in `HARDENING_PROMPT.md` and write new continuation notes.

## State

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`. Branch `hardening/hardening-robustness-new`, created from `dev-split-6ed1571236` (`0358ac7`). HEAD is `456ad14`, 48 commits (S1 25, S2 9, S3 5, S4 9); nothing is pushed.
  - For the report, use `git log --oneline dev-split-6ed1571236..HEAD`. `dev` is an older branch (`2b375a3`).
- Working tree: clean except two untracked files.
  - `tests/tests/test_fuzz.py`: the harness, to be committed in T2.
  - `HARDENING_PROMPT.md`: never commit.
- Stashes belong to the user; leave them alone. Do not even try to read or inspect them.
- No extra worktrees (`/tmp/embit-head` and `/tmp/embit-base` were removed and pruned).
- Ignored leftovers from S3 in the repo root (`.coverage*`, `build/`, `dist/`) predate S4; S4 only refreshed the ignored `src/embit.egg-info` by running M13.
- Measured at `456ad14`:
  - Gate: 241 passed, 83 skipped, 453 subtests on 3.10 and 3.15; the same on 3.13 (`/tmp/embit-hardening/py313`). 17 skips are ctypes backend tests, 66 are documented vector strict skips.
  - libsecp256k1 (`DYLD_LIBRARY_PATH=/tmp/embit-hardening/secp-lib EMBIT_REQUIRE_BACKEND=1`): 258 passed, 66 skipped (only the vector strict skips), 453 subtests.
  - M12, `pytest tests/tests/test_vectors_*.py`: 21 passed, 66 skipped, 445 subtests on both backends.
  - `test_fuzz.py`: 23 passed in about 0.96 s.
  - black clean; `mpy-cross` compiles 49 of 49 files.
  - ruff 220 (unchanged: F405 136, E501 23, B007 22, F401 13, E741 9, F403 4, B905 3, E713 3, E731 2, F841 2, B904 1, E401 1, E721 1).
  - mypy 255 (unchanged: 118 in `liquid/`, 137 outside).
  - Coverage 77.19% line (4916/6369, `liquid/` omitted, `test_fuzz.py` excluded). bip32 84.38, compact 93.02, ec 94.18, psbt 91.98, psbtview 89.83, script 91.39, transaction 95.86, bech32 98.86, base58 100, bip39 98.82; descriptor/arguments 90.11, base 58.33, checksum 98.18, descriptor 81.11, miniscript 75.77, taptree 85.95.
  - M13 (at `04eb12b`): build and `verify_package_artifacts.py --dist-dir /tmp/embit-hardening/dist` pass; the wheel and sdist contain no test or vector files (`MANIFEST.in` prunes `tests`).
- Constraints checked at `456ad14`:
  - The `secp256k1/secp256k1-zkp` gitlink is still `d9560e0`.
  - No changes to `.gitmodules`, `RELEASING.md` or the release workflows (only `ci.yml`, S1's black step).
  - No new `# noqa`, `# type: ignore` or `# pragma: no cover`: the only matching added line is still S1's narrowed `# ruff: noqa: F403`.
- User decisions taken in S4 (asked with the ask_user tool):
  1. Descriptor checksums: enforced by default, as Core's `CheckChecksum` (asked again, answer "enforce"; the alternatives were an opt-in keyword or skipping). Done in `456ad14`.
  2. The user asked to be asked after every commit whether to stop or continue; S4 stopped on the user's request after `456ad14`.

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
```

S4 tests:

- `02d017b`: `test_vectors_schnorr::test_vectors` (15 rows pass; rows 15–18, messages that aren't 32 bytes, are strict skips).
- `58d9419`: `test_vectors_taproot::test_script_pubkeys`, `::test_key_path_signatures`, `::test_fully_signed_transaction`. Control blocks are not checked (no API builds or checks them; the docstring says so).
- `6ac5a0e` (fix): `test_regressions::test_bech32_address_network`. CHANGELOG under Changed.
- `8ddb29a`: `test_vectors_bech32` (4 tests, 76 subtests; 3 strict skips: BIP350's valid v1 address with a 40-byte program, v2 and v16).
- `0c8534a`: `test_vectors_slip39::test_vectors` (41 pass with the BIP32 master xprv; 42–45, extendable backups, are strict skips).
- `9fab012`: `test_vectors_psbt` (6 tests, 120 subtests, 10 strict skips: 8 BIP370 lock times, 1 signer check on the unchecked path, 1 high-R signer signature).
- `bb1fbed`: `test_vectors_descriptor` (4 tests, 131 subtests, 37 conditional strict skips).
- `04eb12b`: README section "Not stored: already copied into the tests".
- `456ad14` (fix): `test_regressions::test_descriptor_checksum`, `test_vectors_descriptor::test_checksums` (all 8 BIP380 checksum vectors). 6 fixture checksums in `test_descriptor.py` corrected. CHANGELOG under Changed and Added (`descriptor.checksum.check_checksum()`).

Pinned citation sources: Bitcoin Core `bitcoin/bitcoin@4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`, BIPs `bitcoin/bips@9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`, SLIP-0039 `satoshilabs/slips@dea491772f32b78a75c1190f2102037f1964fa81` (new in S4).

## Next steps, in order

1. **M5, Core-style script size bound while parsing miniscript (`wsh()` and tapscript leaves).**
   - Core `miniscript.h` `Parse()` (copy in `vectors/bitcoin-core/miniscript.h`): `if (script_size > max_size) return {};` at the top of the parse loop and inside the wrapper loop.
   - `MaxScriptSize()` (lines ~284–296) is `MAX_STANDARD_P2WSH_SCRIPT_SIZE` (3600) for P2WSH. For tapscript it is `MAX_STANDARD_TX_WEIGHT − TX_BODY_LEEWAY_WEIGHT − MAX_TAPSCRIPT_SAT_SIZE` minus its CompactSize, about 329k per leaf; compute it exactly from the header.
   - embit's parser is recursive (`Miniscript.read_from(..., depth=)`). Thread a running size, e.g. an optional keyword holding a mutable counter; adding optional keywords is allowed.
   - Measure with `tools/prof_desc.py`. The 1 MB `wsh(thresh(1,pk(K),s:pk(K)…))` took 2.26 s at `484cfaf` and should end well below 1 s. Descriptors with a checksum now also pay about 0.4 s per MB for `checksum()` (`456ad14`); M5's 1 MB inputs have no `#`.
   - `tr()` stays uncapped; report M5 as not reached for it: 2.15 s per 1 MB on pure Python, 0.28 s with libsecp256k1.
   - Run the descriptor differential check (`scratch/desc_gen.py`, `scratch/desc_eval.py`, below).
2. **PSBT field gaps A–D (S3 review). One commit per group, each with the differential check.**
   - Probe: `.venv/bin/python <this folder>/scratch/psbt_field_probe.py`; every line printed ACCEPTED at `38a58ac`.
   - Core references are in `psbt.h` (`vectors/bitcoin-core/psbt.h`): `ExpectedKeySize(...)` for the key data, `UnserializeFromVector` with `uint256` for the merkle root, the generic duplicate-key check in `PSBTInput`/`PSBTOutput::Unserialize`, `DeserializeHDKeypath` (value length), and `CheckSignatureEncoding` for partial signatures (line ~623).
   - Groups:
     - (A) `0x17`/`0x18` input and `0x05` output keys must have no key data; the merkle root must be 32 bytes.
     - (B) Duplicates of input `0x16`, `0x17`, `0x18` and output `0x05`, `0x07` must raise, not keep the first or last.
     - (C) BIP32 derivation values must be 4 + 4n bytes (`DerivationPath.read_from` reads a short fingerprint).
     - (D) Partial signatures must be DER plus a hash type.
   - `test_vectors_psbt.py` must stay green; it now pins every key-value pair of the 57 valid BIP PSBTs through a round trip.
3. **T2, commit the fuzz harness.**
   - Raise the default `EMBIT_FUZZ_ITERS` (about 3000) while keeping M2 under 60 s, and add seeds from the stored vectors (now all under `tests/tests/data/vectors/`; reuse the loaders of the `test_vectors_*.py` modules or read the files directly).
   - `_descriptors()` has a `wpkh(...)#xxxxxxxx` seed, which now raises `DescriptorError` (checksum); keep it as an invalid seed or give it a real checksum.
   - Rerun `fuzzdrive.py 20000 <seed>` (about 73 s per seed), then M3 with `EMBIT_FUZZ_ITERS=200000` (about 12 min).
   - When the harness is tracked, the gate stops ignoring it.
4. **Section 7 NFKD pin test**: the NFC and NFD forms of a non-ASCII passphrase give different seeds in `bip39.mnemonic_to_seed`.
5. **T4, ruff (220).**
   - Make the star imports in `liquid/pset.py` (84), `liquid/psetview.py` (32) and `liquid/transaction.py` (24) explicit.
   - Fix E501 (23), B007 (22), F401 (13, check re-exports), E741 (9), E713, E731, F841, B904 (`raise … from` compiles with `mpy-cross` 1.29), E401 and E721.
   - Ignore B905 globally; `per-file-ignores` only for `util/secp256k1.py`.
   - Add ruff to the CI `lint` job and delete the TODO.
6. **T5, mypy (255).**
   - First `MAX_KEYS: int | None = None` in `Miniscript` (`miniscript.py:14`), then `mpy-cross`.
   - Target: 0 outside `liquid/`, `liquid/` ≤ 134 through an override, and a CI step. At most 15 new `# type: ignore`, each with its code and a reason.
7. **T7, backend CI job and `test_backend_parity.py`.**
   - CI: `submodules: recursive`, `make -C secp256k1`, install `secp256k1/build/libsecp256k1_linux_x86_64.so` as `/usr/local/lib/libsecp256k1.so` and run `ldconfig`.
   - Skip helpers fail under `EMBIT_REQUIRE_BACKEND=1`. The 66 vector strict skips are documented deviations, not backend skips: they also appear under `EMBIT_REQUIRE_BACKEND=1`. Decide how M10's "0 skips" treats them (count only backend skips, or run the job with `-k "not test_vectors"` plus a separate vector step) and say so in the report.
   - **S4 correction:** at the pinned submodule `d9560e0`, `schnorrsig_sign(msg, sk)` without aux gives the same signature on both backends (0 of 50 differ). Neither equals BIP340's zero-aux signature: both skip the aux masking when aux is `None` (libsecp256k1's old `nonce_function_bip340` NULL-data path). The S3 note that the backends differ was wrong. Parity tests can compare aux-less signatures too.
   - High-S DER signatures are still refused at different points (parse on pure Python, verify on libsecp256k1).
8. **T8, coverage**: `branch = true`, `fail_under`. Now 77.19%; 85% is likely not reached (the ctypes module caps the pure-Python job at about 90%).
9. **T9, `mpy-cross` CI step**: pin `mpy-cross==1.29.0.post2`; the manylinux1_x86_64 wheel's sha256 is `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`. pip takes `--hash` only in a requirements file.
10. **T10, "Errors and limits" in `docs/api/README.md`.**
    - The error contract, `compact.MAX_SIZE`/`read_size()`, and PSBTv2 counts bounded by it.
    - `MAX_MINISCRIPT_DEPTH` 16, `MAX_TAPTREE_DEPTH` 128, `base58.MAX_DECODE_LENGTH` 1000, `Multi.MAX_KEYS` 20 and `MultiA.MAX_KEYS` 999, `MAX_P2SH_SCRIPT_SIZE` 520 and `MAX_P2WSH_SCRIPT_SIZE` 3600, miniscript numbers ≤ 2^31−1.
    - The BIP370/371 field rules and the control block bound.
    - S4: descriptor checksums (`check_checksum()`), and bech32 addresses limited to the HRPs of `embit.networks.NETWORKS`. `docs/api/descriptor/README.md` is an empty stub.
11. **T11 and the final report** (section 9): M1–M13 from a fresh clone.

## Decisions made (justify in the report)

- S1:
  - Miniscript depth 16; MicroPython measurements are in the `2d989e9` body.
  - Taptree depth 128 (consensus).
  - A base58 cap of 1000 characters.
  - Miniscript numbers ≤ 2^31−1.
  - PSET outputs may omit amount and script.
  - A SLIP39 group index ≥ the group count is accepted, as in the reference implementation.
  - Uppercase bech32 is accepted (BIP173).
- S2: see `HARDENING_PROMPT.md` section 3 and the `↳` lines. Among them:
  - `multi`/`multi_a` limits apply while parsing.
  - Taproot leaves get the `wsh()` type checks.
  - BIP389 lengths are checked in `tr()` only.
  - PSBTv2 counts above `MAX_SIZE` raise.
  - Fixed paths apply only to non-ranged descriptors.
  - Derivation indexes must be ASCII digits.
  - Uncompressed keys are rejected only in segwit contexts.
  - The script size check measures the compiled script.
  - `PSBT` reads the global transaction without witnesses; `PSET` keeps `LTransaction`.
- S3:
  - User: no `tr()` cap.
  - BIP370 required locktimes stay in `unknown` after validation, so serialization is unchanged.
  - The control block upper bound (m ≤ 128) is enforced at PSBT parse time per BIP341 and consensus (`TAPROOT_CONTROL_MAX_SIZE`), although Core's PSBT parser checks only the 33 + 32m shape.
  - Both BIP341 SigMsg mistakes are fixed in one commit, because vector 131 (SINGLE|ACP) needs both.
  - Legacy `SIGHASH_SINGLE` without an output is deliberately _not_ aligned with Core.
  - Core's `tx_valid.json` became a vector source although T6 doesn't list it. Core's `sighash.json` can't be used (random 32-bit hash types).
- S4:
  - User: descriptor checksums are enforced by default (`456ad14`). The check runs only when a `#` is present, before parsing (as Core), so a wrong checksum fails fast and inputs without `#` cost nothing extra.
  - `address_to_scriptpubkey()` accepts only the bech32 HRPs of `embit.networks.NETWORKS` (`bc`, `tb`, `bcrt`), like its base58 branch; Liquid addresses go through `embit.liquid.addresses.addr_decode()`. The HRP is checked after a successful decode, so garbage keeps the "Invalid bech32 address" message.
  - Test-only commits use the `tests:` prefix and no CHANGELOG entry (the files are pruned from the packages).
  - `test_slip39.py`, `test_bip32.py` and `test_bip39.py` keep their copied vectors because MicroPython runs them; the stored files are tested on CPython. BIP32 and BIP39 files are not stored (README section in `04eb12b`).
  - Vector tests check every vector of each stored file, beyond T6's minimum where cheap and meaningful: BIP174's signer checks and its two signers, BIP370's lock time tests, BIP341's scriptPubKey cases and signatures, the SLIP39 xprv.
  - BIP341 control blocks are not tested: nothing in embit builds or checks them (PSBT signing uses them as opaque keys; `PublicKey.taproot_tweak()` drops the parity). Not a strict skip, because no call could "still fail".
  - Descriptor vectors use a conditional strict skip: the failure is observed first, then a documented reason (the `REJECTED` table, or an uppercase `H`) must apply, so a skip disappears by itself once embit supports the form.
  - The PSBT unchecked path (`verify_utxos=False`) signing P2PKH from a witness UTXO was recorded as a decision rather than changed, because section 1 calls the signing flow stable and the docs describe that option as an opt-out.

## Decisions needed (report; ask the user when one blocks work)

- The section 7 items: BIP39 NFKD; the submodule URL check in `package-content-verification.yml:49`; witness versions 2–16 in `address_to_scriptpubkey`.
  - S4: BIP350's vectors pin this: its valid v1 address with a 40-byte program and its v2 and v16 addresses are strict skips in `test_vectors_bech32.py`. Core also accepts P2A (v1 with the 2-byte program `4e73`).
- Uppercase `H` as a hardened marker (accepted on purpose, `aaa2ac7`; BIP380 lists it as invalid; strict skip in `test_vectors_descriptor.py`).
- `sh`/`wsh` multipath strictness against BIP389 (pinned by `test_descriptor::test_descriptors` error cases 1–8 and 11, and one strict skip in `test_vectors_descriptor.py`).
- No miniscript sanity checks (Core `IsSane()`).
- `231b954` changed the address of non-ranged descriptors with a fixed path after an xpub.
- A ranged descriptor's `script_pubkey()` is a template built from the keys as written.
- Depth 16, and taptree depth 128 against the MicroPython stack.
- Unsupported descriptor forms (the `REJECTED` table in `test_vectors_descriptor.py`: top-level `pk()` 7, top-level `multi()`/`sortedmulti()` 5, `combo()`/`raw()`/`addr()` 8, `musig()`/`rawtr()` 6, hardened steps after an xpub 3, hardened wildcards 6).
- S3:
  - Legacy `SIGHASH_SINGLE` without an output: `00…01` against Core's `uint256::ONE`. Recommend raising `TransactionError`; never match Core.
  - The PSBTv2 nLockTime ignores the BIP370 required lock times (signs with the fallback lock time or 0). It fails safe and is documented in `docs/api/psbt.md`. S4: BIP370's lock time tests pin it (8 strict skips in `test_vectors_psbt.py`).
  - `PrivateKey.taproot_tweak()` returns the even-Y form, so 4 of 7 BIP341 `tweakedPrivkey` values are the negation; signatures are identical (`test_vectors_taproot.py` accepts either).
  - SLIP39 extendable backups (vectors 42–45) are not supported (their RS1024 customization string is `shamir_extendable`).
  - BIP340 messages that aren't 32 bytes are not supported (vectors 15–18).
  - High-S signatures are rejected (BIP146 LOW_S) where Core's consensus check normalizes S first.
  - Not input-related: `InputScope(unknown={...})` with a non-empty dict raises "Duplicated key".
- S4:
  - **New:** `PSBT.sign_with(..., verify_utxos=False)` and `PSBTView.sign_with(..., verify_utxos=False)` sign a P2PKH (non-witness) input whose only UTXO data is a `witness_utxo`. BIP174, "Data Signers Check For": "If a witness UTXO is provided, no non-witness signature may be created"; Core's `SignPSBTInput()` (`src/psbt.cpp`) returns `INCOMPLETE` before storing such a signature. The default path refuses (it asks for every previous transaction). Options: refuse it on the unchecked path too, as the script commitment checks already do there (recommended; it changes only the explicit opt-out); or keep the documented opt-out. Pinned by a strict skip in `test_vectors_psbt::test_signer_checks`.
  - **Corrected S3 item:** pure-Python and libsecp256k1 `schnorr_sign()` without aux give the same signature at `d9560e0`; both skip BIP340's aux masking, so `PrivateKey.schnorr_sign()` differs from BIP340's recommended signing (which always masks, zeros if no randomness). Aligning it (zero aux by default) changes signatures (constraint 4).
  - Minor, not blocking: a PSBTv2 round trip adds `PSBT_IN_SEQUENCE = 0xffffffff` to inputs without a sequence (21 of BIP370's 24 PSBTv2 vectors). Pre-existing at baseline; BIP370 defines an omitted sequence as `0xffffffff`; Core omits the field. Pinned as the only allowed added pair in `test_vectors_psbt::test_valid`.
  - Expected, not a decision: `PrivateKey.sign()` grinds ECDSA nonces for a low R, so BIP174's second signer's high-R signature differs (strict skip proves `sign(grind=False)` reproduces it); the first signer's PSBT matches byte for byte.
- The M5 result for `tr()` (decided: no cap; report as not reached).

## Vector and citation sources

Local copies are in `vectors/` in this folder. Verify them with `cd vectors && shasum -a 256 -c SHA256SUMS`; all 33 lines should be OK. The repo stores the test vector files under `tests/tests/data/vectors/` (README with URLs and sha256), mirroring the upstream paths.

- BIPs: `https://raw.githubusercontent.com/bitcoin/bips/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/<file>`. Upstream, the CSV is `bip-0340/test-vectors.csv` and the JSON is `bip-0341/wallet-test-vectors.json`; the local copies are flattened to `bip-0340-test-vectors.csv` and `bip-0341-wallet-test-vectors.json`.
- `https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json`
- `https://raw.githubusercontent.com/trezor/python-shamir-mnemonic/4c63da0a50696e58b48f300737c4b540928d134c/vectors.json`
- SLIP-0039 (S4): `https://raw.githubusercontent.com/satoshilabs/slips/dea491772f32b78a75c1190f2102037f1964fa81/slip-0039.md`
- Core: `https://raw.githubusercontent.com/bitcoin/bitcoin/4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa/src/<path>`, with these paths:
  - `script/miniscript.h`, `script/descriptor.cpp`, `psbt.h`
  - `script/interpreter.h`, `script/interpreter.cpp`
  - `primitives/transaction.h`, `consensus/tx_verify.cpp`
  - `test/data/tx_valid.json`, `test/data/sighash.json`
  - S4: `key_io.cpp` (`DecodeDestination`), `psbt.cpp` (`SignPSBTInput`)

```
e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f  bitcoin-bips/bip-0032.mediawiki
b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543  bitcoin-bips/bip-0173.mediawiki
1c73b0d4afe3bf1805656968010261964a3657bf116aa371201dec6d0999047f  bitcoin-bips/bip-0174.mediawiki
34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d  bitcoin-bips/bip-0340-test-vectors.csv
403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f  bitcoin-bips/bip-0341-wallet-test-vectors.json
463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec  bitcoin-bips/bip-0341.mediawiki
63634b06aa8bae88b31929674736e74964c4598684269ac2b0b140c43a7a0dec  bitcoin-bips/bip-0350.mediawiki
b2b6e9099592fa04179383f9a1fd8b201fbeef4470f4c3f1c050d25589979c57  bitcoin-bips/bip-0370.mediawiki
c2e8143a3c9aee0ee38d863cf40947ddf8ee67b4f40a748fb6925ccc5ad4b791  bitcoin-bips/bip-0371.mediawiki
2abd2564a5a7f1905bc45d44255c39bdbae0cb1e7ad1c8b93a6e6c654eac0d2c  bitcoin-bips/bip-0380.mediawiki
f0f6060332f82454f61015815c824eea4b7b6684ce4892ef42d23e4e782fa817  bitcoin-bips/bip-0381.mediawiki
6cd2574998ca0d2141d1c487e70da2dfab47abd6a2dfcc3680af2c241f01fe9d  bitcoin-bips/bip-0382.mediawiki
c46f75e5869386c1852dd187725293822b9e3b761342a966fbcf99adaa112aa2  bitcoin-bips/bip-0383.mediawiki
9d6b32a619e021f50f4b1a07ed8f9d08cfea599c8f484e6b1360ada9aae8541c  bitcoin-bips/bip-0384.mediawiki
8c4963492f1d5b492808e5ece8be75f7f66def37f35d091074fdbfa98a6ddd08  bitcoin-bips/bip-0385.mediawiki
770121b4b33a50bfadfebcd94931dd0ad04159b9fbc1d3b3c3ae17fc0cc16de8  bitcoin-bips/bip-0386.mediawiki
92a1a95be774be27f3f373e15dcd8bf291f542cd62535dd1ccbd95bd1022464e  bitcoin-bips/bip-0387.mediawiki
dfe2d4673bb008565bbb5bcd01438de1c568ba0f46b1dd3bf09ee5df3bd29284  bitcoin-bips/bip-0389.mediawiki
9ec36e702689e8c910cc0d06d2950f32b6a6c66725af096a0731de465e3049af  bitcoin-bips/bip-0390.mediawiki
fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8  python-mnemonic/vectors.json
13ebecebdd869dd2bc2cdf69e7ce3a158cf106cac76c39d17682b1c6cdabbdc4  python-shamir-mnemonic/vectors.json
337fe0c85a9d0ba898c00b115cb7380fea98547d7b0b1928474755cce1cf137b  bitcoin-core/descriptor.cpp
49a61b1485a8b9cdef05fde976069367241b4f98ab60848915d4141ecd68eb04  bitcoin-core/interpreter.cpp
e22719ed2cdd2cd381ae183bb0b16c8204d7b8b1da103435d0f2e084fa809e96  bitcoin-core/interpreter.h
a6c37cca87bbd65710e970b7c28c2704eae2e60d4031e392f27094199f687e0e  bitcoin-core/miniscript.h
f1bfd9b6b797afac9e2d3d2376d7aee32b6bcb041672630234c06c2321cd6c62  bitcoin-core/psbt.h
52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924  bitcoin-core/sighash.json
329c0f009edcda9dc2d3ff00e16066b1ff0f47d349a74c5cfb933aec4492c3fa  bitcoin-core/transaction.h
0abeb1a6e4b942e4e43ef8d49b7356c1f6204bcb14163f24153f4d0ec5418011  bitcoin-core/tx_valid.json
45de31c846d87b202b46f1e314cbd07869c0b3e598cdc7b18342e2fe24de3fc0  bitcoin-core/tx_verify.cpp
93b9a8a502c96bd68b0a03db71d00c905559a29c393458e83dd12340198b1aaa  bitcoin-core/key_io.cpp
ac3a06c19b64593bb9c0acfa9deb8d6b3a69525a601324fdf24dbdd254d95bf8  satoshilabs-slips/slip-0039.md
8bf83cdeab7e72168e88ab1c6a4072584421d8a16c54a27fe582ae79a4e8b92e  bitcoin-core/psbt.cpp
```

BIP32 count, corrected in S4: its test vectors hold 50 extended keys (34 in vectors 1–4, 16 invalid in vector 5, two of them with unknown version prefixes), all in `test_bip32.py`, plus the 4 seeds.

## Tools (in this folder; they survive a reboot)

- `gate.sh`: the pre-commit gate. It runs black, `mpy-cross` on the changed `src` files, and pytest on 3.10 and 3.15 in parallel.
  - It ignores `test_fuzz.py` while that file is untracked, and doesn't run 3.13; run 3.13 before reporting M1 (`/tmp/embit-hardening/py313/bin/python -m pytest -q -p no:cacheprovider --cov-report= --ignore=tests/tests/test_fuzz.py`).
  - It runs untracked `test_vectors_*.py` files too, so move parked work out of `tests/` before gating something else.
- S1: `fuzzdrive.py ITERS [SEED] [targets…]`, `fuzzstats.py`, `minimize.py TARGET INPUT`, `linecov.py coverage.json`. The fuzz scripts import the stdlib `unittest` before `tests.test_fuzz`, because `tests/unittest.py` would shadow it.
- `tools/`:
  - `descvec.py` (glob `bip-03[89]*`), `desceval.py`, `psbtvec.py`, `prof_desc.py`.
  - PSBT differential check: `diffcheck.py`, `gen_mutants.py`, `eval_mutants.py`.
  - Setup: `mkdir -p /tmp/embit-vectors && cp -R <this folder>/vectors /tmp/embit-vectors/dl && .venv/bin/python <this folder>/tools/descvec.py /tmp/embit-vectors/dl/bitcoin-bips`. The last command writes `/tmp/embit-vectors/desc.json`.
- `scratch/` (they read `/tmp/embit-vectors/dl/...` or take a path argument):
  - S3: `bip340eval.py`, `bip341eval.py`, `txvalid_eval.py`, `txvalid_wpkh.py`, `highs.py`, `whyerr.py`, `psbt_field_probe.py` (next step 2).
  - S4: `bech32eval.py` (BIP173/350 lists against embit), `psbtcases.py` (PSBT vector lists incl. signer checks, roles and lock times; import it with `PYTHONPATH=<this folder>/scratch`).
  - S4 differential checks for strings, run from the repo root: `addr_gen.py N` then `addr_eval.py <out>` in each tree (address corpus and checksum-preserving mutator of the fuzz harness); `desc_gen.py N` then `desc_eval.py <out>` (descriptor corpus plus the same seeds with correct checksums). They write `/tmp/embit-hardening/s4/*.pkl`; compare the two outputs line by line.
- Differential check for PSBTs, to prove valid input is unchanged:
  - `git worktree add --detach /tmp/embit-head <previous commit>`.
  - `diffcheck.py /tmp/embit-head/src <out>` against `diffcheck.py src <out>`.
  - `gen_mutants.py 3000`, then `eval_mutants.py` for both trees, then compare. Explain any difference with `scratch/whyerr.py`.
  - Afterwards `git worktree remove --force /tmp/embit-head && git worktree prune`.
- "Fails without the fix": keep the worktree at HEAD (before committing) and run `PYTHONPATH=/tmp/embit-head/src .venv/bin/python -m pytest -q --no-cov -p no:cacheprovider <tests>`. `PYTHONPATH` takes precedence over the editable install. Prefer this to `git stash`.
- Mutation sanity checks for new tests (S4): load the test module with `importlib.util.spec_from_file_location` from the repo root, monkeypatch the library function, and run the `TestCase` with the stdlib `unittest.TextTestRunner(stream=io.StringIO())`; count failures with and without the patch.
- M13: `.venv/bin/python -m build --sdist --wheel --no-isolation --outdir /tmp/embit-hardening/dist && .venv/bin/python tools/verify_package_artifacts.py --dist-dir /tmp/embit-hardening/dist`.

## Environment

`/tmp` is wiped on reboot. Recreate it from the repo root:

```sh
mkdir -p /tmp/embit-hardening/mpy-out
for v in 3.10 3.13; do d=/tmp/embit-hardening/py${v/./}; uv venv --python $v $d && uv pip install --python $d/bin/python pip && $d/bin/python -m pip install --require-hashes -r constraints-dev.txt && $d/bin/python -m pip install --no-deps -e .; done
uv venv --python 3.13 /tmp/embit-hardening/tools && uv pip install --python /tmp/embit-hardening/tools/bin/python pip
echo 'mpy-cross==1.29.0.post2 --hash=sha256:bc050b78286ad81827b97e0081ca3b28159a3abfc417d2d6171a242e7ef34374' > /tmp/embit-hardening/mpy-cross-mac.txt
/tmp/embit-hardening/tools/bin/python -m pip install --require-hashes --no-deps -r /tmp/embit-hardening/mpy-cross-mac.txt
make -C secp256k1 && mkdir -p /tmp/embit-hardening/secp-lib && cp secp256k1/build/libsecp256k1_darwin_arm64.dylib /tmp/embit-hardening/secp-lib/libsecp256k1.dylib
mkdir -p /tmp/embit-vectors /tmp/embit-hardening/s4 && cp -R <this folder>/vectors /tmp/embit-vectors/dl
```

- At the start of S4 both `/tmp` folders still existed; `/tmp/embit-vectors/dl` lacked `bip-0341.mediawiki` and `bitcoin-core/` and was refreshed from this folder.
- The repo `.venv` is Python 3.15.2; use it and never recreate it. Pinned tools: ruff 0.15.11, black 26.3.1, mypy 1.19.1, pytest 9.0.3 (native subtests), coverage 7.13.5, build 1.2.2.post1.
- The ctypes backend: `DYLD_LIBRARY_PATH=/tmp/embit-hardening/secp-lib` (plus `EMBIT_REQUIRE_BACKEND=1`).
- MicroPython v1.29.0 unix port: `/tmp/embit-hardening/micropython/ports/unix/build-standard/micropython`, and a 32 KB-stack build in `build-stack32k/`. To rebuild:
  - `git clone --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git`, then `make -C mpy-cross`.
  - In `ports/unix`: `make submodules && make MICROPY_PY_FFI=0`.
  - For the 32 KB build add `BUILD=build-stack32k CFLAGS_EXTRA="-DUNIX_STACK_MULTIPLIER=4/5"`.
- actionlint 1.7.12 (checksum-verified): `/tmp/embit-hardening/actionlint`.

## Working conventions

- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core or the BIP at a pinned commit, quoting the exact text. Add the trailer `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.
- If a vector exposes a bug, commit the fix first (with its own regression test and CHANGELOG entry), then the `tests: add the … test vectors` commit.
- **After every commit, ask the user with the ask_user tool whether to stop (and update `HARDENING_PROMPT.md` and the notes) or continue.** The user asked for this in S4.
- CHANGELOG: stricter parsing goes under `### Changed`; wrong results go under `### Fixed`; new public names under `### Added`. There are two `### Fixed` headings (`[Unreleased]` and 0.8.1), so anchor edits on the preceding line. Test-only commits have no entry.
- Stage with `git add -u` plus new files by name, never `git add -A`. Check `rtk proxy git diff --cached --name-only` before every commit; the editor has staged the untracked files before.
- **Write the commit message file and run `git commit` sequentially, never as parallel tool calls.** Keep drafts in `<session folder>/files/commit-messages/`.
- Use `rtk proxy git …` whenever git output is read by a program (patches, `diff --name-only`). rtk reformats git output.
- **S4: `rtk grep` silently prints nothing for patterns with `|` alternation.** Use the grep tool or `/usr/bin/grep -E`.
- **S4: pytest collects module-level functions named `test_*` in test files** (a helper called `test_vectors_text()` was collected); name helpers otherwise.
- **S4: parallel `edit` and `view` calls on one file can race;** the view may show the old content. Re-read with a separate call.
- Never chain `git stash push`/`pop` after a command that can fail, and never pop without confirming the push created a stash. Use the worktree + `PYTHONPATH` method instead.
- Modules imported by `tests/tests/__init__.py` also run under the MicroPython unittest shim (`tests/unittest.py`):
  - Use only the assert methods it defines (no `assertLessEqual`), and avoid `bytes.hex()`.
  - Guard CPython-only imports.
  - Liquid-only tests go in `test_psetview.py` or `test_liquid.py`.
  - `test_fuzz.py` and `test_vectors_*.py` are CPython-only (they may use any `unittest` feature, `json`, `csv`, `re`).
- Vector tests: one `subTest` per vector (pytest 9 reports them natively); strict skips (check that the vector still fails for the documented reason, then `skipTest(reason)`; if it passes, fail with "remove this skip", or use the conditional form of `test_vectors_descriptor.py`); a count check that every vector of the file was read.
- For parser and sighash changes, run a differential check (PSBT tools, or the S4 address/descriptor scripts).
- `.git-blame-ignore-revs` lists `6d208d2`. Update it if history is ever rewritten before that commit.
