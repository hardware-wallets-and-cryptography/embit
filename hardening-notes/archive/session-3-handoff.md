# embit hardening: continuation notes (end of session 3, 2026-11-25)

The task is `HARDENING_PROMPT.md` in the repo root: the original prompt plus per-item status (`↳` lines) with commit evidence, updated at the end of S3. It is untracked and must never be committed. Read it first, then this file.

This file replaces the session 2 notes (`/Users/anton.yurovskykh/.copilot/session-state/343be30b-fcc5-4854-979f-a1cbda9596e8/files/handoff.md`). Everything from them that still matters is repeated here. This folder is self-contained: the gate, tools, scratch scripts and all vector and citation sources are copied here.

## Resume prompt (paste into the next run)

> Continue the embit hardening task in `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit` on branch `hardening/hardening-robustness-new`. First read `HARDENING_PROMPT.md` (repo root; untracked, never commit it) and `/Users/anton.yurovskykh/.copilot/session-state/16386830-39e7-4a0c-8867-fef6cfff8493/files/handoff.md`. Recreate `/tmp/embit-hardening` and `/tmp/embit-vectors` if they are gone, check that the gate is green, then work through "Next steps" in order. The rules are unchanged: one defect per commit, each with its regression test, CHANGELOG entry and Core/BIP citation; run the gate before every commit; don't push. When you stop, update the ↳ annotations in `HARDENING_PROMPT.md` and write new continuation notes.

## State

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`. Branch `hardening/hardening-robustness-new`, created from `dev-split-6ed1571236` (`0358ac7`). HEAD is `ed9ea52`, 39 commits (S1 25, S2 9, S3 5); nothing is pushed.
  - For the report, use `git log --oneline dev-split-6ed1571236..HEAD`. `dev` is an older branch (`2b375a3`).
- Working tree: clean except two untracked files.
  - `tests/tests/test_fuzz.py`: the harness, to be committed in T2.
  - `HARDENING_PROMPT.md`: never commit.
- Stashes belong to the user; leave them alone. Do not even try to read or inspect them.
- No extra worktrees: `/tmp/embit-head` was removed and pruned.
- Measured at `ed9ea52`:
  - Gate: 220 passed, 25 skipped, 48 subtests passed on 3.10 and 3.15. 17 skips are ctypes backend tests; 8 are documented vector skips.
  - `test_fuzz.py`: 23 passed in about 0.9 s.
  - black clean; `mpy-cross` compiles 49 of 49 files.
  - Not re-measured in S3: ruff (220 at `484cfaf`), mypy (255; 137 outside `liquid/`), coverage (76.15%), Python 3.13, M13.
- Constraints checked at `ed9ea52`:
  - The `secp256k1/secp256k1-zkp` gitlink is still `d9560e0`.
  - No changes to `.gitmodules`, `RELEASING.md` or the release workflows.
  - No new `# noqa`, `# type: ignore` or `# pragma: no cover`. The only matching added line on the branch narrows S1's file-level `# ruff: noqa: F403, E722` in `util/secp256k1.py` to `F403` (`ac06f60`).
- User decisions taken in S3 (asked with the ask_user tool):
  1. Descriptor checksum: enforce it as Core's `CheckChecksum` does when a checksum is present, and correct the 6 stale fixture checksums.
  2. `tr()` descriptor size: no cap (Core has none); report M5 as not reached for `tr()` on pure Python.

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
```

S3 regression tests:

- `8b14481`: `test_psbt_versions::test_v2_required_locktimes_are_in_range`.
- `38a58ac`: `test_taproot::test_taproot_input_field_sizes`.
- `088e0ef`: `test_psbt_versions::test_zero_sequence_is_kept`, `test_psetview::test_pset_zero_sequence_is_kept`.
- `da4abd3`: `test_vectors_taproot::test_key_path_sighashes`, `test_taproot::test_single_sighash_needs_an_output`. This commit also created `tests/tests/data/vectors/` (README + BIP341 JSON).
- `ed9ea52`: `test_vectors_transaction::test_signatures_verify` (+ Core `tx_valid.json`).

Pinned citation sources (unchanged): Bitcoin Core `bitcoin/bitcoin@4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`, BIPs `bitcoin/bips@9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`.

## Next steps, in order

1. **T6, store the remaining vectors and add `test_vectors_*.py` (M12).**
   - Use one `tests: add the … test vectors` commit per source; test-only commits use the `tests:` prefix in this repo's history. If a vector exposes a bug, commit the fix first, with its own regression test and CHANGELOG entry.
   - Copy each file verbatim from `vectors/` (this folder) to `tests/tests/data/vectors/<source>/…`, mirroring the upstream path (e.g. `bitcoin-bips/bip-0340/test-vectors.csv`). Add a README row with the sha256.
   - Conventions already used in `test_vectors_taproot.py` and `test_vectors_transaction.py`:
     - CPython only; never imported from `tests/tests/__init__.py`.
     - One `subTest` per vector (pytest 9 reports them natively).
     - **Strict skips**: check that the vector still fails, then `skipTest(reason)`; if it passes, fail with "remove this skip".
   - a. **BIP340** (`test_vectors_schnorr.py`), scratch `scratch/bip340eval.py`:
     - Rows with a secret key: `PrivateKey(sk).xonly() == pk`, and `embit.util.secp256k1.schnorrsig_sign(msg, sk, None, aux) == sig`. Both backends take `extra_data=aux`; don't use `PrivateKey.schnorr_sign()`, it takes no aux.
     - Verify with `ec.PublicKey.from_xonly(pk).schnorr_verify(ec.SchnorrSig(sig), msg)`. An `ECError` from `from_xonly` counts as False.
     - Rows 15–18 have messages that aren't 32 bytes: strict skip.
   - b. **BIP341** (extend `test_vectors_taproot.py`), scratch `scratch/bip341eval.py`:
     - `scriptPubKey` cases: build the tree from raw scripts with the `RawLeaf(TapLeaf)` helper from the scratch script. Check `TapTree.tweak()` against `merkleRoot`, `PublicKey.taproot_tweak()` against `tweakedPubkey`, and `p2tr()` and `.address(NETWORKS["main"])`. Control blocks: strict skip, because there is no public builder and `taproot_tweak()` drops the parity.
     - Key path: `tw.secret` equals `tweakedPrivkey` or its negation mod n, which is the documented even-Y deviation. Verified in S3 after `da4abd3`: all 7 sighashes match, and `schnorrsig_sign(sighash, tw.secret, None, bytes(32))` reproduces all 7 witness signatures. `auxiliary.fullySignedTx` round-trips.
   - c. **BIP173 and BIP350** (`test_vectors_bech32.py`):
     - Parse the `* <tt>…</tt>` items, handling the `0xHH + ` prefix and ` + 0xHH` suffix. BIP173's `?1ezyfcl` line has trailing text.
     - Valid strings: `bech32.bech32_decode()` returns `Encoding.BECH32` (BIP173 list) or `BECH32M` (BIP350 list). Invalid strings decode to `(None, None, None)` or the other encoding.
     - Addresses: take them from BIP350. BIP173's v1+ addresses use bech32 checksums, which BIP350 made invalid; use only BIP173's v0 entries.
     - Valid addresses: `bech32.decode("bc"/"tb", addr)` rebuilds the scriptPubKey hex, and `address_to_scriptpubkey()` matches it for v0 and v1. v2–v16 (`BC1SW50QGDZ25J`, `bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs`) are a strict skip: they are rejected (section 7 decision).
     - Invalid addresses: `decode()` fails for both HRPs, and `address_to_scriptpubkey()` raises `EmbitError` or `ValueError`.
   - d. **SLIP39** (`test_vectors_slip39.py`):
     - Valid: `ShareSet([Share.parse(m) …]).recover(b"TREZOR") == secret`, and `HDKey.from_seed(secret).to_base58() == xprv`. The xprv isn't tested anywhere yet.
     - Invalid: `ValueError`.
     - 42–45 (extendable backups): strict skip.
   - e. **BIP174, BIP370 and BIP371** (`test_vectors_psbt.py`): parse the mediawiki like `tools/psbtvec.py` `cases()`.
     - Valid: `PSBT.parse`, then an idempotent round trip, and `PSBTView.view` reading every scope.
     - Invalid: `PSBT.parse` raises, and so does `PSBTView` (view plus scopes).
     - All 112 pass now.
   - f. **Descriptors, BIP380–390** (`test_vectors_descriptor.py`): parse like `tools/descvec.py` `sections()`; its glob is now `bip-03[89]*`, because `bip-0350`/`0370`/`0371` sit in the same folder. Evaluate like `tools/desceval.py`; 131 of 168 pass. Strict skips for the 37:
     - top-level `pk()`: 7;
     - top-level `multi()`/`sortedmulti()`: 5;
     - `combo()`/`raw()`/`addr()`: 8;
     - `musig()`/`rawtr()`: 6;
     - hardened wildcard `*h`/`*'`: 6;
     - hardened steps after an xpub: 3;
     - uppercase `H` (BIP380 invalid "Invalid hardened indicators"): 1;
     - `sh(multi(2,xpub/<1;2;3>/0/*,xpub/0/*,…<3;4;5>/*))` multipath strictness: 1.
     - Invalid vectors of unsupported forms pass because the form is rejected; note that in the docstring.
     - Checksum section: only `checksum("raw(deadbeef)") == "89f8spxm"` is testable until step 2.
   - g. README: a row per file, plus a "Not stored, already in the tests" section. S3 verified that test_bip32.py has all 48 BIP32 keys and 4 seeds, and test_bip39.py all 24 English vectors.
   - h. Run M12 on both backends: `DYLD_LIBRARY_PATH=/tmp/embit-hardening/secp-lib EMBIT_REQUIRE_BACKEND=1 .venv/bin/python -m pytest -q --no-cov tests/tests/test_vectors_*.py`. Run M13 to confirm no test data in the wheel.
2. **Descriptor checksum (BIP380; the user approved enforcing it).**
   - Core: `descriptor.cpp` `CheckChecksum()`, lines 2987–3018 at `4cf0f7c8` (copy in `vectors/bitcoin-core/descriptor.cpp`).
     - Reject more than one `#`.
     - A checksum part must be exactly 8 characters (an empty one after `#` is invalid) and must equal `checksum(payload)`.
     - Characters outside `INPUT_CHARSET` make `checksum()` raise `DescriptorError`.
     - No `#` at all is still accepted.
   - Today `Descriptor.from_string` (`descriptor.py:333-338`) accepts anything after `#`.
   - Put the check in a function in `embit.descriptor.checksum` that `from_string` calls (adding a name is allowed). The 8 BIP380 checksum vectors all use `raw()`, which embit can't parse, so test them against that function.
   - Correct the fixtures in `tests/tests/test_descriptor.py`; only the 8 characters after `#` change: line 181 `qjluv5ue`→`d666ke4x`, 224 `x09nw3rv`→`x4eunkev`, 226 `tfk3syfj`→`rvls2xxl`, 228 `szdmyf2d`→`ja4mzecv`, 299 `cwycq5x`→`cwycq5xu`, 303 `deguz53x`→`0c289srf`.
   - Lines 224–228 are hand-edited copies in the _invalid_ list. With the right checksum they keep failing on the multipath error they are meant to test.
   - CHANGELOG under Changed. Report it as a stricter-parsing change the user approved.
3. **M5, Core-style script size bound while parsing miniscript (`wsh()` and tapscript leaves).**
   - Core `miniscript.h` `Parse()` (copy in `vectors/bitcoin-core/miniscript.h`): `if (script_size > max_size) return {};` at the top of the parse loop and inside the wrapper loop.
   - `MaxScriptSize()` (lines ~284–296) is `MAX_STANDARD_P2WSH_SCRIPT_SIZE` (3600) for P2WSH. For tapscript it is `MAX_STANDARD_TX_WEIGHT − TX_BODY_LEEWAY_WEIGHT − MAX_TAPSCRIPT_SAT_SIZE` minus its CompactSize, about 329k per leaf; compute it exactly from the header.
   - embit's parser is recursive (`Miniscript.read_from(..., depth=)`). Thread a running size, e.g. an optional keyword holding a mutable counter; adding optional keywords is allowed.
   - Measure with `tools/prof_desc.py`. The 1 MB `wsh(thresh(1,pk(K),s:pk(K)…))` took 2.26 s at `484cfaf` and should end well below 1 s.
   - `tr()` stays uncapped; report M5 as not reached for it: 2.15 s per 1 MB on pure Python, 0.28 s with libsecp256k1.
4. **PSBT field gaps A–D (S3 review). One commit per group, each with the differential check.**
   - Probe: `.venv/bin/python <this folder>/scratch/psbt_field_probe.py`; every line printed ACCEPTED at `38a58ac`.
   - Core references are in `psbt.h` (`vectors/bitcoin-core/psbt.h`): `ExpectedKeySize(...)` for the key data, `UnserializeFromVector` with `uint256` for the merkle root, the generic duplicate-key check in `PSBTInput`/`PSBTOutput::Unserialize`, `DeserializeHDKeypath` (value length), and `CheckSignatureEncoding` for partial signatures (line ~623).
   - Groups:
     - (A) `0x17`/`0x18` input and `0x05` output keys must have no key data; the merkle root must be 32 bytes.
     - (B) Duplicates of input `0x16`, `0x17`, `0x18` and output `0x05`, `0x07` must raise, not keep the first or last.
     - (C) BIP32 derivation values must be 4 + 4n bytes (`DerivationPath.read_from` reads a short fingerprint).
     - (D) Partial signatures must be DER plus a hash type.
5. **T2, commit the fuzz harness.**
   - Raise the default `EMBIT_FUZZ_ITERS` (about 3000) while keeping M2 under 60 s, and add seeds from the stored vectors.
   - Rerun `fuzzdrive.py 20000 <seed>` (about 73 s per seed), then M3 with `EMBIT_FUZZ_ITERS=200000` (about 12 min).
6. **Section 7 NFKD pin test**: the NFC and NFD forms of a non-ASCII passphrase give different seeds in `bip39.mnemonic_to_seed`.
7. **T4, ruff (220 at `484cfaf`).**
   - Make the star imports in `liquid/pset.py` (84), `liquid/psetview.py` (32) and `liquid/transaction.py` (24) explicit.
   - Fix E501 (23), B007 (22), F401 (13, check re-exports), E741 (9), E713, E731, F841, B904 (`raise … from` compiles with `mpy-cross` 1.29), E401 and E721.
   - Ignore B905 globally; `per-file-ignores` only for `util/secp256k1.py`.
   - Add ruff to the CI `lint` job and delete the TODO.
8. **T5, mypy (255).**
   - First `MAX_KEYS: int | None = None` in `Miniscript` (`miniscript.py:14`), then `mpy-cross`.
   - Target: 0 outside `liquid/`, `liquid/` ≤ 134 through an override, and a CI step. At most 15 new `# type: ignore`, each with its code and a reason.
9. **T7, backend CI job and `test_backend_parity.py`.**
   - CI: `submodules: recursive`, `make -C secp256k1`, install `secp256k1/build/libsecp256k1_linux_x86_64.so` as `/usr/local/lib/libsecp256k1.so` and run `ldconfig`.
   - Skip helpers fail under `EMBIT_REQUIRE_BACKEND=1`.
   - The parity tests must pass aux explicitly: on pure Python, `schnorr_sign` without aux differs from libsecp256k1. They also need to expect high-S DER signatures to be refused at different points (parse on pure Python, verify on libsecp256k1).
10. **T8, coverage**: `branch = true`, `fail_under`. 85% is likely not reached (the ctypes module caps the pure-Python job at about 90%).
11. **T9, `mpy-cross` CI step**: pin `mpy-cross==1.29.0.post2`; the manylinux1_x86_64 wheel's sha256 is `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`. pip takes `--hash` only in a requirements file.
12. **T10, "Errors and limits" in `docs/api/README.md`.**
    - The error contract, `compact.MAX_SIZE`/`read_size()`, and PSBTv2 counts bounded by it.
    - `MAX_MINISCRIPT_DEPTH` 16, `MAX_TAPTREE_DEPTH` 128, `base58.MAX_DECODE_LENGTH` 1000, `Multi.MAX_KEYS` 20 and `MultiA.MAX_KEYS` 999, `MAX_P2SH_SCRIPT_SIZE` 520 and `MAX_P2WSH_SCRIPT_SIZE` 3600, miniscript numbers ≤ 2^31−1.
    - The BIP370/371 field rules and the control block bound.
13. **T11 and the final report** (section 9): M1–M13 from a fresh clone.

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
  - User: enforce descriptor checksums; no `tr()` cap.
  - BIP370 required locktimes stay in `unknown` after validation, so serialization is unchanged.
  - The control block upper bound (m ≤ 128) is enforced at PSBT parse time per BIP341 and consensus (`TAPROOT_CONTROL_MAX_SIZE`), although Core's PSBT parser checks only the 33 + 32m shape.
  - Both BIP341 SigMsg mistakes are fixed in one commit, because vector 131 (SINGLE|ACP) needs both.
  - Legacy `SIGHASH_SINGLE` without an output is deliberately _not_ aligned with Core: aligning it would sign a transaction-independent message.
  - Core's `tx_valid.json` became a vector source although T6 doesn't list it: the legacy sighash bug needed an authoritative check. Core's `sighash.json` can't be used, because all 500 cases use random 32-bit hash types, which embit rejects by design.
  - Vector tests use native subtests with strict skips.

## Decisions needed (report; ask the user when one blocks work)

- The section 7 items: BIP39 NFKD; the submodule URL check in `package-content-verification.yml:49`; witness versions 2–16 in `address_to_scriptpubkey`.
- Uppercase `H` as a hardened marker (accepted on purpose, `aaa2ac7`; BIP380 lists it as invalid).
- `sh`/`wsh` multipath strictness against BIP389 (pinned by `test_descriptor::test_descriptors` error cases 1–8 and 11).
- No miniscript sanity checks (Core `IsSane()`).
- `231b954` changed the address of non-ranged descriptors with a fixed path after an xpub.
- A ranged descriptor's `script_pubkey()` is a template built from the keys as written.
- Depth 16, and taptree depth 128 against the MicroPython stack.
- Unsupported descriptor forms (the T6 skip list above).
- S3:
  - Legacy `SIGHASH_SINGLE` without an output: `00…01` against Core's `uint256::ONE`. Recommend raising `TransactionError`; never match Core.
  - The PSBTv2 nLockTime ignores the BIP370 required lock times (signs with the fallback lock time or 0). It fails safe and is documented in `docs/api/psbt.md`. Implementing it changes signing.
  - Pure-Python `schnorr_sign()` without aux skips BIP340's aux masking, so signatures differ between backends; both are valid. Aligning them changes signatures.
  - `PrivateKey.taproot_tweak()` returns the even-Y form, so 4 of 7 BIP341 `tweakedPrivkey` values are the negation; signatures are identical.
  - SLIP39 extendable backups (vectors 42–45) are not supported.
  - BIP340 messages that aren't 32 bytes are not supported (vectors 15–18).
  - High-S signatures are rejected (BIP146 LOW_S) where Core's consensus check normalizes S first. On pure Python the parse fails, on libsecp256k1 the verify, and pure Python also rejects S = ⌊n/2⌋.
  - Not input-related: `InputScope(unknown={...})` with a non-empty dict raises "Duplicated key".
- The M5 result for `tr()` (decided: no cap; report as not reached).

## Vector and citation sources

Local copies are in `vectors/` in this folder. Verify them with `cd vectors && shasum -a 256 -c SHA256SUMS`; all 30 lines should be OK.

- BIPs: `https://raw.githubusercontent.com/bitcoin/bips/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/<file>`. Upstream, the CSV is `bip-0340/test-vectors.csv` and the JSON is `bip-0341/wallet-test-vectors.json`; the local copies are flattened to `bip-0340-test-vectors.csv` and `bip-0341-wallet-test-vectors.json`.
- `https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json`
- `https://raw.githubusercontent.com/trezor/python-shamir-mnemonic/4c63da0a50696e58b48f300737c4b540928d134c/vectors.json`
- Core, added in S3: `https://raw.githubusercontent.com/bitcoin/bitcoin/4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa/src/<path>`, with these paths:
  - `script/miniscript.h`, `script/descriptor.cpp`, `psbt.h`
  - `script/interpreter.h`, `script/interpreter.cpp`
  - `primitives/transaction.h`, `consensus/tx_verify.cpp`
  - `test/data/tx_valid.json`, `test/data/sighash.json`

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
```

## Tools (in this folder; they survive a reboot)

- `gate.sh`: the pre-commit gate. It runs black, `mpy-cross` on the changed `src` files, and pytest on 3.10 and 3.15 in parallel.
  - It ignores `test_fuzz.py` while that file is untracked, and doesn't run 3.13; run 3.13 before reporting M1.
  - It does run untracked `test_vectors_*.py` files, so move parked work out of `tests/` before gating something else.
- S1: `fuzzdrive.py ITERS [SEED] [targets…]`, `fuzzstats.py`, `minimize.py TARGET INPUT`, `linecov.py coverage.json`. The fuzz scripts import the stdlib `unittest` before `tests.test_fuzz`, because `tests/unittest.py` would shadow it.
- `tools/`:
  - `descvec.py` (glob fixed in S3), `desceval.py`, `psbtvec.py`, `prof_desc.py`.
  - Differential check: `diffcheck.py`, `gen_mutants.py`, `eval_mutants.py`.
  - Setup: `mkdir -p /tmp/embit-vectors && cp -R <this folder>/vectors /tmp/embit-vectors/dl && .venv/bin/python <this folder>/tools/descvec.py /tmp/embit-vectors/dl/bitcoin-bips`. The last command writes `/tmp/embit-vectors/desc.json`.
- `scratch/` (S3; they read `/tmp/embit-vectors/dl/...` or take a path argument):
  - `bip340eval.py`, `bip341eval.py`.
  - `txvalid_eval.py <tx_valid.json>` (legacy P2PKH/P2PK) and `txvalid_wpkh.py <tx_valid.json>` (BIP143; 23 of 23 verify).
  - `highs.py` (high-S classification).
  - `whyerr.py <src> <line…>` explains differing lines of the mutant comparison.
  - `psbt_field_probe.py` (step 4).
- Differential check, to prove valid input is unchanged:
  - `git worktree add --detach /tmp/embit-head <previous commit>`.
  - `diffcheck.py /tmp/embit-head/src <out>` against `diffcheck.py src <out>`.
  - `gen_mutants.py 3000`, then `eval_mutants.py` for both trees, then compare. Explain any difference with `scratch/whyerr.py`.
  - Afterwards `git worktree remove --force /tmp/embit-head && git worktree prune`.
- "Fails without the fix": keep the worktree at HEAD (before committing) and run `PYTHONPATH=/tmp/embit-head/src .venv/bin/python -m pytest -q --no-cov -p no:cacheprovider <tests>`. `PYTHONPATH` takes precedence over the editable install. Prefer this to `git stash`.

## Environment

`/tmp` is wiped on reboot. Recreate it from the repo root:

```sh
mkdir -p /tmp/embit-hardening/mpy-out
for v in 3.10 3.13; do d=/tmp/embit-hardening/py${v/./}; uv venv --python $v $d && uv pip install --python $d/bin/python pip && $d/bin/python -m pip install --require-hashes -r constraints-dev.txt && $d/bin/python -m pip install --no-deps -e .; done
uv venv --python 3.13 /tmp/embit-hardening/tools && uv pip install --python /tmp/embit-hardening/tools/bin/python pip
echo 'mpy-cross==1.29.0.post2 --hash=sha256:bc050b78286ad81827b97e0081ca3b28159a3abfc417d2d6171a242e7ef34374' > /tmp/embit-hardening/mpy-cross-mac.txt
/tmp/embit-hardening/tools/bin/python -m pip install --require-hashes --no-deps -r /tmp/embit-hardening/mpy-cross-mac.txt
make -C secp256k1 && mkdir -p /tmp/embit-hardening/secp-lib && cp secp256k1/build/libsecp256k1_darwin_arm64.dylib /tmp/embit-hardening/secp-lib/libsecp256k1.dylib
```

- The repo `.venv` is Python 3.15.2; use it and never recreate it. Pinned tools: ruff 0.15.11, black 26.3.1, mypy 1.19.1, pytest 9.0.3 (native subtests), coverage 7.13.5.
- The ctypes backend: `DYLD_LIBRARY_PATH=/tmp/embit-hardening/secp-lib` (plus `EMBIT_REQUIRE_BACKEND=1`).
- MicroPython v1.29.0 unix port: `/tmp/embit-hardening/micropython/ports/unix/build-standard/micropython`, and a 32 KB-stack build in `build-stack32k/`. To rebuild:
  - `git clone --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git`, then `make -C mpy-cross`.
  - In `ports/unix`: `make submodules && make MICROPY_PY_FFI=0`.
  - For the 32 KB build add `BUILD=build-stack32k CFLAGS_EXTRA="-DUNIX_STACK_MULTIPLIER=4/5"`.
- actionlint 1.7.12 (checksum-verified): `/tmp/embit-hardening/actionlint`.

## Working conventions

- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core or the BIP at a pinned commit, quoting the exact text. Add the trailer `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.
- CHANGELOG: stricter parsing goes under `### Changed`; wrong results go under `### Fixed`. There are two `### Fixed` headings (`[Unreleased]` and 0.8.1), so anchor edits on the preceding line.
- Stage with `git add -u` plus new files by name, never `git add -A`. Check `rtk proxy git diff --cached --name-only` before every commit; the editor has staged the untracked files before.
- **Write the commit message file and run `git commit` sequentially, never as parallel tool calls.**
- **S3: use `rtk proxy git …` whenever git output is read by a program** (patches, `stash list --format`, `diff --name-only`). rtk reformats git output, and a patch saved through it was unusable.
- **S3: never chain `git stash push`/`pop` after a command that can fail, and never pop without confirming the push created a stash.** A push with nothing to save followed by a pop pops the user's stash. Use the worktree + `PYTHONPATH` method instead.
- Modules imported by `tests/tests/__init__.py` also run under the MicroPython unittest shim (`tests/unittest.py`):
  - Use only the assert methods it defines (no `assertLessEqual`), and avoid `bytes.hex()`.
  - Guard CPython-only imports.
  - Liquid-only tests go in `test_psetview.py` or `test_liquid.py`.
  - `test_fuzz.py` and `test_vectors_*.py` are CPython-only.
- For parser and sighash changes, run the differential check above.
- `.git-blame-ignore-revs` lists `6d208d2`. Update it if history is ever rewritten before that commit.
