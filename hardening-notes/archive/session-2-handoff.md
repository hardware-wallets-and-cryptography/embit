# embit hardening: continuation notes (end of session 2, 2026-11-25)

The task is `HARDENING_PROMPT.md` in the repo root. It holds the original prompt plus per-item status (`↳` lines) with commit evidence. It is untracked and must never be committed. Read it first, then this file.

This file replaces the session 1 notes (`/Users/anton.yurovskykh/.copilot/session-state/9ffcf950-be76-4931-a901-f4f246018cb2/files/handoff.md`). Everything from them that still matters is repeated here.

## Resume prompt (paste into the next run)

> Continue the embit hardening task in `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit` on branch `hardening/hardening-robustness-new`. First read `HARDENING_PROMPT.md` (repo root; untracked, never commit it) and `/Users/anton.yurovskykh/.copilot/session-state/343be30b-fcc5-4854-979f-a1cbda9596e8/files/handoff.md`. Recreate `/tmp/embit-hardening` if it is gone, check that the gate is green, then work through "Next steps" in order. The rules are unchanged: one defect per commit, each with its regression test, CHANGELOG entry and Core/BIP citation; run the gate before every commit; don't push. When you stop, update the ↳ annotations in `HARDENING_PROMPT.md` and write new continuation notes.

## State

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`. Branch `hardening/hardening-robustness-new`, created from `dev-split-6ed1571236` (`0358ac7`). HEAD is `484cfaf`, 34 commits; nothing is pushed.
  - For the report, use `git log --oneline dev-split-6ed1571236..HEAD`. `dev` is an older branch (`2b375a3`).
- Working tree: clean except two untracked files.
  - `tests/tests/test_fuzz.py`: the harness, to be committed in T2.
  - `HARDENING_PROMPT.md`: never commit.
- Stashes belong to the user; leave them alone.
  - `stash@{0}: Hardening` (2026-11-25 18:21) is the user's backup of the two untracked files.
  - `stash@{1..3}` predate this work.
- Measured at `484cfaf`. Raw output is in `s2-metrics.log` and `s2-mypy.log` in this folder.
  - pytest (fuzz excluded): 213 passed / 17 skipped on 3.10, 3.13 and 3.15.
  - `test_fuzz.py`: 23 passed in 0.87 s.
  - black: clean.
  - `mpy-cross`: compiles 49 of 49 files.
  - ruff: 220 errors.
  - mypy: 255 errors, 137 outside `liquid/` and 118 inside.
  - Line coverage: 76.15% (4817/6326).
- Constraints checked at `484cfaf`:
  - The submodule is still at `d9560e0`.
  - No changes to `.gitmodules`, `RELEASING.md` or the release workflows.
  - No added `# noqa`, `# type: ignore` or `# pragma: no cover` lines.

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
```

Pinned citation sources used in session 2 commit bodies:

- Bitcoin Core: `bitcoin/bitcoin@4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa` (master on 2026-11-25).
- BIPs: `bitcoin/bips@9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`.

## Next steps, in order

1. **BIP370/371 field checks (9 invalid PSBT vectors are accepted).**
   - The code is in `InputScope.read_value` (`src/embit/psbt.py`). `PSBTView.input()` and the Liquid `LInputScope` go through it; confirm the `PSETView` path.
   - BIP370:
     - `PSBT_IN_REQUIRED_TIME_LOCKTIME` (`0x11`) must be 4 bytes and at least 500000000.
     - `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` (`0x12`) must be 4 bytes, above 0 and below 500000000.
     - Today both only end up in `unknown`. `V2_FIELDS` already rejects them in v0.
   - BIP371:
     - `PSBT_IN_TAP_KEY_SIG` (`0x13`) and the `PSBT_IN_TAP_SCRIPT_SIG` (`0x14`) value must be 64 or 65 bytes.
     - The `PSBT_IN_TAP_LEAF_SCRIPT` (`0x15`) key data is a control block of 33 + 32·m bytes with m ≤ 128.
     - Check the exact wording in `vectors/bitcoin-bips/bip-0371.mediawiki` first.
   - Signing and verification are "stable" (prompt §1): add parse-time validation and regression tests only.
   - Make two commits: BIP370 locktimes, then BIP371 lengths.
   - Afterwards `tools/psbtvec.py` must report `fails 0`, and the differential check against the previous HEAD must show identical output for valid input (see "Tools").
2. **T6, store the vectors and add `test_vectors_*.py` (M12).**
   - Copy the needed files from `vectors/` (this folder) into `tests/tests/data/vectors/<source>/`. Add a `README.md` with each file's URL, commit SHA and sha256 (listed below).
   - Don't duplicate what the tests already have. BIP32 1–5 (all 48 keys) and the 24 English BIP39 vectors are fully in `test_bip32.py`/`test_bip39.py`; record that in the README. SLIP39 is missing 5 of the 45 vectors. BIP173/350 are missing some generic strings (for example `a12uel5l`, `?1ezyfcl`, `A1G7SGD8` and most Bech32m strings).
   - The new tests run on CPython only: never import them from `tests/tests/__init__.py`. Parse the upstream text in the test, as `tools/descvec.py` and `tools/psbtvec.py` do.
   - Skip unsupported forms with a reason, and list them as deviations in the report.
     - Top-level `pk()`, `pkh()`, `multi()` and `sortedmulti()`.
     - `combo()`, `raw()`, `addr()`, `rawtr()` and `musig()` (BIP390).
     - Hardened steps after a key, and `*h`.
     - The uppercase `H` and `sh`/`wsh` multipath deviations (Decisions needed).
   - Descriptor status now: 131 of 168 pass. The 8 BIP380 checksum cases depend on the checksum decision.
   - Not checked yet:
     - BIP340 CSV. Check whether embit's Schnorr API takes messages that aren't 32 bytes; the current CSV has some.
     - BIP341 JSON: scriptPubKey construction and key-path sighashes.
   - Run M12 on both backends, the ctypes one with `DYLD_LIBRARY_PATH=/tmp/embit-hardening/secp-lib`.
   - Run M13 to confirm the wheel holds no test data (`MANIFEST.in` prunes `tests`).
3. **M5, descriptors with thousands of keys (open).**
   - Measured at `484cfaf` on pure Python:

     | 1 MB descriptor                                | Time   | Result                                                 |
     | ---------------------------------------------- | ------ | ------------------------------------------------------ |
     | `wsh(thresh(1,pk(K),s:pk(K)...))`, 13,697 keys | 2.26 s | `DescriptorError`, but only after every key was parsed |
     | `tr()` balanced tree of 14,083 x-only leaves   | 2.15 s | accepted                                               |
     | `tr()` tree of 8,008 xpub leaves               | 1.66 s | accepted                                               |

     With libsecp256k1 the three take 0.75, 0.28 and 0.53 s.

   - About 80% of the time is `pow` in `util/key.py` `modsqrt`, which is point decompression in `ec.PublicKey.parse`. Measure with `tools/prof_desc.py`.
   - Options:
     - a. Account the `wsh()` script size while parsing, so it stops near 3600 bytes (about 100 keys).
     - b. Cap keys or leaves per descriptor. Core has no constant for this, so it needs a justification.
     - c. Cap the descriptor string length, justified by MicroPython RAM.
     - d. Lazy point decompression. This is performance work, out of scope per §8.
   - This probably needs a decision from the user. Proposal: (a) for `wsh`, plus (b) or (c) for `tr`.

4. **⛔ Descriptor checksum (BIP380), blocked on a decision.** Ask the user.
   - `embit.descriptor.checksum.checksum()` exists and is linear (0.37 s/MB).
   - Enforcing it in `Descriptor.from_string` fails two existing tests because of stale fixture checksums: `x09nw3rv`, `qjluv5ue`, `tfk3syfj`, `szdmyf2d`, `deguz53x`, and the 7-character `cwycq5x`.
   - Fixing those fixtures changes existing tests (constraint 7), so the user must agree first.
5. **T2, the fuzz harness.**
   - Raise the default `EMBIT_FUZZ_ITERS` while keeping M2 under 60 s; about 3000 should fit.
   - Add T6 vectors as seeds, then commit `tests/tests/test_fuzz.py`.
   - Re-run the campaign with `.venv/bin/python <this folder>/fuzzdrive.py 20000 <seed>`. In S1 this took about 73 s per seed, and seeds 10–12 were green.
   - Then run M3 with `EMBIT_FUZZ_ITERS=200000`, estimated at about 12 minutes.
6. **§7 NFKD pin test.** Pin that `bip39.mnemonic_to_seed` does not normalize: the NFC and NFD forms of a non-ASCII passphrase give different seeds. Write up the options in the report.
7. **T4, ruff (220 errors).**
   - All 140 F403/F405 come from the star imports in `liquid/pset.py` (84), `liquid/psetview.py` (32) and `liquid/transaction.py` (24). Make those imports explicit. `per-file-ignores` are allowed only for `util/secp256k1.py`, which already has a file-level `# ruff: noqa: F403`.
   - Fix the rest:
     - E501 (23).
     - B007 (22): rename the loop variables to `_`.
     - F401 (13): check for re-exports first.
     - E741 (9).
     - E713 (3), E731 (2), F841 (2).
     - B904 (1): `raise ... from`, which compiles with `mpy-cross` 1.29.
     - E401 (1), E721 (1).
   - Ignore B905 (3) globally in `pyproject.toml` (MicroPython has no `zip(strict=)`).
   - Add ruff to the CI `lint` job and delete the TODO in the `tests` job.
8. **T5, mypy (255 errors, 137 outside `liquid/`).**
   - Start with the 2 errors from `8ea3f86`: annotate `MAX_KEYS: int | None = None` in `Miniscript` (`miniscript.py:14`), then run `mpy-cross`.
   - Target: 0 errors outside `liquid/`, and `liquid/` at or below 134 through a per-module override, with a CI step.
   - At most 15 new `# type: ignore`, each with its code and a reason.
9. **T7, backend CI and parity tests.**
   - Check out with `submodules: recursive`, then `make -C secp256k1`.
   - Install `secp256k1/build/libsecp256k1_linux_x86_64.so` as `/usr/local/lib/libsecp256k1.so` and run `ldconfig`. The loader tries the repo's `.libs` first, then `ctypes.util.find_library`.
   - Under `EMBIT_REQUIRE_BACKEND=1`, the skip helpers in `test_bindings`, `test_ecdh`, `test_liquid` and `test_threading` must fail instead of skip.
   - Add `test_backend_parity.py` (about 500 seeded cases).
   - Locally at the S1 baseline: 197 passed, 0 skipped, `ctypes_secp256k1` at 72.35% (target 75%).
10. **T8, coverage (76.15%).**
    - Enable `branch = true` and set `fail_under`.
    - Below target: bip32 84.4, compact 93.0, ec 93.7, psbt 90.9, psbtview 89.0, script 91.3, transaction 89.0; descriptor/base 58.3, descriptor 80.7, miniscript 75.8.
    - `ctypes_secp256k1.py` (698 statements, 10% covered) caps the pure-Python job at about 90%, so 85% is likely not reached. Report it with that evidence.
11. **T9, the `mpy-cross` CI step.**
    - Pin `mpy-cross==1.29.0.post2`. The manylinux1_x86_64 wheel's sha256 is `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`.
    - pip accepts `--hash` only in a requirements file, so the step writes one.
12. **T10, docs.** Add an "Errors and limits" section to `docs/api/README.md` covering:
    - the error contract (`EmbitError`/`ValueError`);
    - `compact.MAX_SIZE` and `read_size()`, and PSBTv2 counts bounded by it;
    - `MAX_MINISCRIPT_DEPTH` 16 and `MAX_TAPTREE_DEPTH` 128;
    - `base58.MAX_DECODE_LENGTH` 1000;
    - `Multi.MAX_KEYS` 20 and `MultiA.MAX_KEYS` 999;
    - `MAX_P2SH_SCRIPT_SIZE` 520 and `MAX_P2WSH_SCRIPT_SIZE` 3600;
    - miniscript numbers up to 2^31−1.
13. **T11 and the final report.** Run M1–M13 from a fresh clone, then write the report per §9.

## Decisions made (justify in the report)

- S1:
  - Miniscript depth 16 instead of 100. On MicroPython v1.29.0, operations fail between depth 16 and 39 on a 32 KB stack and between 47 and 104 on 80 KB. Specter DIY's STM32F469 has a 16 KB stack. The measurements are in the `2d989e9` commit body.
  - Taptree depth 128, as consensus sets it.
  - A base58 cap of 1000 characters.
  - Miniscript numbers at most 2^31−1.
  - PSET outputs may omit the amount and script (Elements `doc/pset.mediawiki`).
  - A SLIP39 group index at or above the group count is accepted, as in the reference implementation.
  - Uppercase bech32 is accepted (BIP173).
- S2:
  - `multi()` and `multi_a()` limits apply while parsing, before the extra key is read (Core: `descriptor.cpp` ParseScript and `miniscript.h` Parse).
  - Taproot leaves get the same type checks as `wsh()` (BIP379: the top level is type B). Like `wsh()`, they get no sanity checks.
  - The BIP389 length check in `tr()` ignores keys without a multipath specifier. The stricter `sh`/`wsh` check is kept because existing tests pin it.
  - PSBTv2 counts above `MAX_SIZE` raise `PSBTError`. Smaller counts are still not trusted: scopes are created as they are read, and the view reads every input before allocating per-input data.
  - Fixed derivation paths are applied only for non-ranged descriptors. A ranged one keeps compiling its keys as written, which `test_descriptors` relies on.
  - Derivation indexes must be ASCII digits; leading zeros are fine. `parse_path("m/44h/")` is still valid, but key origins with a trailing `/` are not (BIP380).
  - Uncompressed keys are rejected only in segwit contexts (`wpkh`, `wsh`, `tr` and leaves); `pkh()` and `sh()` still accept them.
  - The script size check measures the compiled script, because `Key.__len__` assumes compressed keys. `sh()` is capped at 520 bytes (consensus push limit), `wsh()` at 3600 (Core's `MAX_STANDARD_P2WSH_SCRIPT_SIZE`).
  - `PSBT` reads the global transaction without witnesses. `PSET` keeps `LTransaction.parse()`, because Elements writes an explicit witness flag.

## Decisions needed (for the report; ask the user when one blocks work)

- The §7 items: BIP39 NFKD, the submodule URL check in `package-content-verification.yml:49`, and witness versions 2–16 in `address_to_scriptpubkey`.
- Descriptor checksum enforcement (blocked; step 4).
- Uppercase `H` as a hardened marker: accepted on purpose (`aaa2ac7`), but BIP380 marks it invalid.
- `sh`/`wsh` multipath strictness against BIP389. Error cases 1–8 and 11 in `test_descriptor::test_descriptors` pin the current behavior.
- No miniscript sanity checks; Core rejects miniscript that isn't sane (`IsSane()`).
- `231b954` changed the address of non-ranged descriptors with a fixed path after an xpub. The old address was wrong, but someone may have stored it.
- A ranged descriptor's `script_pubkey()` returns a template built from the keys as written, not an address.
- The M5 bound for descriptors with many keys (step 3).
- Depth 16, and taptree depth 128 against the MicroPython stack (S1).
- Unsupported descriptor forms, to document as intentional.

## Vector sources (T6)

Local copies are in `vectors/` in this folder. Verify them with `cd vectors && shasum -a 256 -c SHA256SUMS`.

- `https://raw.githubusercontent.com/bitcoin/bips/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/<file>`. Upstream, the CSV is `bip-0340/test-vectors.csv` and the JSON is `bip-0341/wallet-test-vectors.json`; the local copies are flattened to `bip-0340-test-vectors.csv` and `bip-0341-wallet-test-vectors.json`.
- `https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json`
- `https://raw.githubusercontent.com/trezor/python-shamir-mnemonic/4c63da0a50696e58b48f300737c4b540928d134c/vectors.json`

```
e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f  bitcoin-bips/bip-0032.mediawiki
b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543  bitcoin-bips/bip-0173.mediawiki
1c73b0d4afe3bf1805656968010261964a3657bf116aa371201dec6d0999047f  bitcoin-bips/bip-0174.mediawiki
34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d  bitcoin-bips/bip-0340-test-vectors.csv
403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f  bitcoin-bips/bip-0341-wallet-test-vectors.json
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
```

## Tools (in this folder; they survive a reboot)

- `gate.sh` is the pre-commit gate: black, `mpy-cross` on the changed `src` files, and pytest on 3.10 and 3.15 in parallel. It ignores `test_fuzz.py` while that file is untracked, and it doesn't run 3.13; run 3.13 before reporting M1.
- From S1:
  - `fuzzdrive.py ITERS [SEED] [targets…]`: timing per target and failures grouped by class.
  - `fuzzstats.py ITERS [targets…]`: the share of mutants each target accepts.
  - `minimize.py TARGET INPUT`: a delta-debugging minimizer.
  - `linecov.py coverage.json`: line coverage per module, with target markers.
  - The fuzz scripts import the stdlib `unittest` before `tests.test_fuzz`, because `tests/unittest.py` would shadow it.
- `tools/` (S2):
  - Setup: `mkdir -p /tmp/embit-vectors && cp -R <this folder>/vectors /tmp/embit-vectors/dl && python3 <this folder>/tools/descvec.py /tmp/embit-vectors/dl/bitcoin-bips`. The last command writes `/tmp/embit-vectors/desc.json`.
  - `.venv/bin/python tools/desceval.py src` lists descriptor vector passes and failures.
  - `.venv/bin/python tools/psbtvec.py src` checks the BIP174/370/371 PSBTs with `PSBT` (parse plus round trip) and `PSBTView` (every scope).
  - Differential check, to prove valid input is unchanged:
    - `git worktree add --detach /tmp/embit-head <old commit>`.
    - `tools/diffcheck.py <src dir> <out>` hashes `serialize()` of every PSBT/PSET fixture in the tests.
    - `tools/gen_mutants.py 3000` writes 6000 PSBT/PSET mutants to `/tmp/mutants.pkl`.
    - `tools/eval_mutants.py <src dir> <out>` records each mutant's outcome. Compare the old and new outputs, then run `git worktree remove /tmp/embit-head`.
  - `tools/prof_desc.py`: M5 timing of 1 MB descriptors, plus a cProfile run.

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

- The repo `.venv` is Python 3.15.2. Use it and never recreate it. Pinned tools: ruff 0.15.11, black 26.3.1, mypy 1.19.1, pytest 9.0.3, coverage 7.13.5.
- MicroPython v1.29.0 unix port: `/tmp/embit-hardening/micropython/ports/unix/build-standard/micropython`, plus a 32,000-byte-stack build in `build-stack32k/`.
  - To rebuild: `git clone --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git`, then `make -C mpy-cross`.
  - Then, in `ports/unix`: `make submodules && make MICROPY_PY_FFI=0`.
  - For the 32 KB build, add `BUILD=build-stack32k CFLAGS_EXTRA="-DUNIX_STACK_MULTIPLIER=4/5"`.
- actionlint 1.7.12, checksum-verified, is at `/tmp/embit-hardening/actionlint`.

## Working conventions

- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core or the BIP at a pinned commit. Add the trailer `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.
- Show that each regression test fails without its fix:
  - `git stash push -q -- src`, run the test, `git stash pop -q`.
  - Then check `git stash list`; `stash@{0}` must still be the user's "Hardening".
- Staging:
  - Stage with `git add -u` plus new files by name. Never `git add -A`.
  - Check `git diff --cached --name-only` before every commit. The editor sometimes stages the two untracked files (it happened at the start of S1 and of S2); unstage them with `git restore --staged`.
- **Write the commit message file and run `git commit` sequentially, never as parallel tool calls.** In S2 that race committed a stale message, which had to be amended.
- The pre-commit hook runs black.
- CHANGELOG has two `### Fixed` headings, for `[Unreleased]` and for 0.8.1. Insert above `## [0.8.2]`.
- Modules imported by `tests/tests/__init__.py` also run under the MicroPython unittest shim (`tests/unittest.py`):
  - Use only the assert methods it defines; it has no `assertLessEqual`. Avoid `bytes.hex()`.
  - Guard CPython-only imports, as `clock()` and `tracemalloc` are guarded in `test_parsing.py`.
  - Liquid-only tests go in `test_psetview.py` or `test_liquid.py`.
  - `test_fuzz.py` and the future `test_vectors_*.py` are CPython-only.
- For parser changes, run the differential check above. It was used for `898be77` and `484cfaf`.
- `.git-blame-ignore-revs` lists `6d208d2`. Update it if history is ever rewritten before that commit.
