# embit hardening notes

Everything needed to continue and finish the embit hardening task lives in this
folder; nothing outside the repository is needed. Start here.

**Only Python 3.10 and the custom MicroPython 1.12 build may run, for anything
(the user's rule since S9; [Interpreters](#interpreters)).**

- [`HARDENING_PROMPT.md`](HARDENING_PROMPT.md): the task. The original prompt
  plus per-item status (`↳` lines) with commit evidence, last updated at the end
  of session 9 (S9). Sections 3 and 4 hold the defect tables and the metrics;
  section 9 describes the final report.
- This file: the current state, next steps, decisions, tools, environment and
  working conventions (the "continuation notes").
- [`mpy-cross.md`](mpy-cross.md): how to run the M11 MicroPython syntax check
  (with MicroPython 1.12's `mpy-cross`, the one f469-disco uses, since S8).
- [`gate.sh`](gate.sh): the pre-commit gate.
- [`tools/`](tools): fuzz drivers and differential-check tools (S6 added the
  namespace and AST comparisons, S7 the AST comparison without annotations and
  the mypy counts).
- [`scratch/`](scratch): one-off check scripts from sessions 3 to 9,
  [`scratch/s5-probes/`](scratch/s5-probes) (MicroPython stack probe and shim),
  [`scratch/s6/`](scratch/s6) (S6 differential scripts),
  [`scratch/s7/`](scratch/s7) (S7: the backend comparison, MicroPython runner,
  shim generator and CI dry run),
  [`scratch/s8/`](scratch/s8) (S8: the MicroPython 1.12 build f469-disco
  runs, a test runner, the per-commit check, and the stack, heap and timing
  probes), and [`scratch/s9/`](scratch/s9) (S9: the coverage gap viewer and the
  WIF prefix comparison).
- `drafts/`: removed in S6 once T2 was committed; put commit message drafts in
  a new `drafts/` or outside the repository, and delete them once committed.
- [`sources/`](sources): pinned copies of every upstream file the commits cite
  (Bitcoin Core, Elements, BIPs, SLIP-0039, Trezor vectors), with sha256 sums.
- [`archive/`](archive): the notes of sessions 1 to 4, historical only.

The folder is committed on the hardening branch (user decision after S5,
2026-12-01): the task file and the notes are versioned with the work they
describe. It isn't packaged (`MANIFEST.in` doesn't include it), and CI's checks
cover `src` and `tests` only.

## Interpreters

The user's rule since S9, with no exception: "only custom build of MicroPython and Python 3.10 are allowed". The gate checks it before anything else.

- **CPython: Python 3.10 only** (3.10.22, from uv). Two venvs qualify, the repository's `.venv` and `hardening-notes/embit-hardening/py310` (Environment). Run them by path, `.venv/bin/python` or `hardening-notes/embit-hardening/py310/bin/python`, never as a bare `python` or `python3`: on this Mac `python3` is Homebrew's 3.15 and there is no `python`. Give uv `--python 3.10` every time. The rule covers everything that runs Python: pytest, black, ruff, mypy, build, pre-commit and its hook environments, the tools and scratch scripts, MicroPython's build (`build_mp112.sh` passes `PYTHON=` the `py310` interpreter to make) and containers.
- **MicroPython: the custom build only**, MicroPython 1.12 as `scratch/s8/build_mp112.sh` builds it from f469-disco's pins (`hardware-wallets-and-cryptography/micropython@6bdf1b6`) into `hardening-notes/embit-hardening/mp112/bin`. `micropython`, f469-disco's unix build with its `secp256k1`, `hashlib` and `hmac` usermods, runs every MicroPython test and probe; `micropython-32k` the stack checks; `mpy-cross` M11. The `-stock` builds of the same checkout only run the pure-Python backend with the shim (S8).
- **Not allowed:** any other CPython (3.11 to 3.15, Homebrew's, macOS's, a container's own), MicroPython v1.29.0 or any other MicroPython, and `mpy-cross` from PyPI. Where this folder mentions them, it records sessions 1 to 8: don't repeat those runs.
- **Commits:** the black hook's environment in the shared pre-commit cache (`~/.cache/pre-commit`) was built with Homebrew's Python 3.15. Commit with `PRE_COMMIT_HOME=$PWD/hardening-notes/embit-hardening/pre-commit git commit ...`: pre-commit then builds and uses its own environment there with `.venv`'s Python 3.10 (for `language_version: python3` it takes the interpreter that runs it), and the gate checks that environment.
- If an allowed interpreter is missing or reports another version, stop and tell the user; never substitute another.
- CI (S9, user decisions): the `backend` job runs on Python 3.10 and the `micropython` job gives MicroPython's make a 3.10 `PYTHON` (`3b67988`), and the `action-pin-policy` job sets up 3.10 (`b1abe4f`). The `tests` matrix keeps 3.10 to 3.13, the versions `pyproject.toml` lists, so M1's 3.13 half is left to CI. `scratch/s7/ci_backend_dryrun.sh` stays disabled: it bootstraps uv with Ubuntu's Python 3.12 and names 3.13; bringing it back means uv's release binary (checked against its published sha256) instead of Ubuntu's python3, and `--python 3.10`.
- S9 deleted the leftovers of forbidden interpreters (Environment). The rule lives in these notes; the user declined a Copilot Memory entry for it.

## Resume prompt (paste into the next run)

> Continue the embit hardening task in `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit` on branch `hardening/hardening-robustness-new`. First read `hardening-notes/README.md` (the continuation notes) and `hardening-notes/HARDENING_PROMPT.md` (the task, with its status). Recreate `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening` and `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-vectors` if they are gone (the "Environment" section of `hardening-notes/README.md`), check that the gate (`bash hardening-notes/gate.sh`) is green, then work through the "Next steps" of `hardening-notes/README.md` in order. Use only Python 3.10 and the custom MicroPython 1.12 build, never any other interpreter (the "Interpreters" section of `hardening-notes/README.md`). The rules are: one defect per commit, each with its regression test, CHANGELOG entry and Core/BIP citation; run the gate before every commit; don't push. After every commit ask user if we should stop and update the notes or continue. When you stop, update the ↳ annotations in `hardening-notes/HARDENING_PROMPT.md` and the continuation notes in `hardening-notes/README.md`, and commit them on their own as `hardening-notes: ...`.

## State

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`. Branch `hardening/hardening-robustness-new`, created from `dev-split-6ed1571236` @ `0358ac7`; that branch no longer exists locally, and `master` is the older `2b375a3`.
  - Code: 98 commits up to `03c66e1` (S1 25, S2 9, S3 5, S4 9, S5 7, S6 20, S7 18, S8 1, S9 4). The notes commits (`hardening-notes: ...`) change only this folder; the first one, `5726f2e`, also added the two git-ignored folders to `.gitignore`.
  - The user pushed the branch through `5726f2e` after S5, through the S6 notes commit `7cc6325` after S6 (the user had rebased it) and through the S7 notes commit after S7. S8 rewrote the branch from its first changed commit on the user's request (see State, S8); publishing it takes a force push, which is the user's. S9's commits are local too.
  - For the report, list the code commits with `git log --oneline 0358ac7..HEAD --invert-grep --grep='^hardening-notes:'` (98 at `03c66e1`).
- Working tree: clean after the S9 notes commit. The MicroPython 1.12 builds are in `hardening-notes/embit-hardening/mp112` (S9 rebuilt them with Python 3.10), the pre-commit cache whose black runs on 3.10 in `hardening-notes/embit-hardening/pre-commit`, S9's data in `hardening-notes/embit-hardening/s9` (all git-ignored).
- The stashes belong to the user; leave them alone. Do not even try to read or inspect them.
- No extra worktrees: S9 removed `hardening-notes/embit-hardening/head` at the end (recreate it as in Tools). colima, the Linux VM of the CI dry runs, is stopped.
- The repo `.venv` is Python 3.10.22 (checked in S9), with the pinned tools black 26.3.1, ruff 0.15.11, mypy 1.19.1, pytest 9.0.3, coverage 7.13.5, build 1.2.2.post1 (all in `constraints-dev.txt`), and pre-commit 4.5.1, which the commit hook runs. Never recreate it; if it isn't Python 3.10, stop and tell the user (Interpreters). The gate takes black and pytest from the `hardening-notes/embit-hardening/py310` venv.
- Measured on Python 3.10 at `03c66e1` (S9; the S7 figures at `877883b` matched these but for the tests S9 added):
  - Gate: 281 passed, 97 skipped, 453 subtests (31 skips are backend tests without the library, 66 documented vector strict skips); the MicroPython tests on 1.12: 230 tests, 2 CPython-only skips.
  - libsecp256k1 (`DYLD_LIBRARY_PATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/secp-lib EMBIT_REQUIRE_BACKEND=1`): 312 passed, 66 skipped (only the vector strict skips), 453 subtests; at `b1abe4f`, with `-k "not test_vectors"` as CI runs it, 289 passed and no skip, and `ctypes_secp256k1.py` 78% of its lines over both steps.
  - M12, `pytest tests/tests/test_vectors_*.py`: 21 passed, 66 skipped, 453 subtests on both backends.
  - M2, `pytest tests/tests/test_fuzz.py` with coverage on: 23 passed in 16.1 s. M3 not re-run since S5 (200,000 mutants per target passed at `0242374`, same harness).
  - black clean; ruff 0. S8: MicroPython 1.12's `mpy-cross` compiles the 43 modules f469-disco freezes (`src` without `embit/util`) at every commit; `util/ctypes_secp256k1.py` (CPython only) has f-strings, which 1.12 can't parse.
  - mypy: `mypy src` reports nothing; `liquid/` has 97 with the override removed (`.venv/bin/python hardening-notes/tools/mypycount.py`). 2 `# type: ignore` in `src` (`descriptor/arguments.py`, `util/ctypes_secp256k1.py`).
  - Coverage, the M9 command (`pytest --cov=embit --cov-branch`, pure Python, harness included): 78.50% line (5120/6522), 76.08% with branches (1974 of 2802 branches); at `b1abe4f`, before S9's tests, 78.45% and 76.01%. Per module, line: bip32 87.28, compact 100 (93.02 before `03c66e1`), ec 94.42, psbt 93.76, psbtview 90.62, script 92.05, transaction 96.88, bech32 98.86, base58 100, bip39 98.82; descriptor/arguments 91.44, base 58.33, checksum 98.18, descriptor 82.05, miniscript 77.47, taptree 86.29; ctypes_secp256k1 10.04, py_secp256k1 67.67, util/key 72.41. With libsecp256k1 (S7, `877883b`): 87% line in total, ctypes_secp256k1 78% line and 72% with branches.
  - M13: build and `verify_package_artifacts.py --dist-dir hardening-notes/embit-hardening/dist` pass.
  - MicroPython stack depth (S8, MicroPython 1.12, f469-disco's unix build, `scratch/s5-probes/mp_depth.py` at `badb60b`): an `and_v` chain with the depth limit lifted parses up to 19 levels on the 32 KB stack and 53 on 80 KB, `Descriptor.from_string()` 17 and 51. At the limit, every operation works on both stacks (`scratch/s8/mp_maxdepth.py`).
- S8, measured at `badb60b` with `scratch/s8/percommit.sh master..HEAD` (all 118 commits from `master`): at every commit, embit's MicroPython tests pass on MicroPython 1.12 (f469-disco's unix build: 226 tests and 2 CPython-only skips at `badb60b`), pytest passes, and 1.12's `mpy-cross` compiles the 43 frozen modules.
- Constraints checked at `03c66e1` (S9): the `secp256k1/secp256k1-zkp` gitlink is `d9560e0`; `.gitmodules`, `RELEASING.md` and the release workflows untouched (`ci.yml` has S1's black step, S6's ruff step, S7's mypy step and backend job, S8's `micropython` job, and S9's Python 3.10 for the backend, `micropython` and `action-pin-policy` jobs); in `src` and `tests`, the only added lines matching `# noqa`, `type: ignore` or `pragma: no cover` are S7's two `# type: ignore`, each with its code and reason.
- User decisions in S9:
  - Only Python 3.10 and the custom MicroPython 1.12 build may run (Interpreters); the notes, the gate, the scripts and CI follow it (`de2f256`, `3b67988`, `b1abe4f`); the `tests` matrix keeps 3.10 to 3.13; the `-stock` 1.12 builds are allowed; the leftovers of other interpreters deleted.
  - The user's staged edit of `HARDENING_PROMPT.md`'s status heading was unstaged and committed with the notes (`de2f256`).
  - `Witness.__hash__` raises `TypeError`: fix it in its own commit before the `script` coverage tests, citing Python's data model as no Core/BIP applies (Next steps).
  - Stop after `03c66e1` and update the notes.
- User decisions in S8 (the session started from the type-comment fix of the typing commits):
  - Fold the type-comment fix into the typing commits it belongs to (MicroPython 1.12 can't parse variable annotations), with their messages updated; the `micropython` CI job and the README paragraph form their own commit (`badb60b`).
  - Re-check every MicroPython claim in the commit bodies on MicroPython 1.12, the version f469-disco runs, not v1.29.0, and put the 1.12 results in the bodies.
  - Make the tests that MicroPython runs pass on 1.12 at every commit, each fix folded into the commit that added the test (option 1 of 3); keep `from None` in `6a8e1c4` and reword its reason for 1.12.
  - No `Co-authored-by` trailer on any commit: S8 removed the 55 that S1 to S5 commits carried.
  - Keep the S8 harness in this folder with its running steps (`scratch/s8/`, Tools, Environment, `mpy-cross.md`).
  - History rewritten in the scratch worktree and the hashes this folder cites remapped to the new commits; the old tip stays on `backup/hardening-robustness-new-before-typecomments`.
- User decisions in S7:
  - Correct the S6 notes commit's hash after the user's rebase (`7cc6325`).
  - Fix the blind sum's argument checks too (`6a95a53`), and every defect the backend comparison found (`f628db5`, `b8248be`, `d39f5d6`, `c069e81`, `c138558`), each in its own commit; the three found on the way (`72ca397`, `c6ce5d1`, `fa46eb3`) were reported after their commits and the user continued.
  - `secp256k1.ctx`: a `# type: ignore[attr-defined]` (option 1 of 3); `KeyHash.parse_key()`: the planned `# type: ignore[override]`.
  - M10: the CI job's main step deselects the vector tests (0 skips); the vector tests get their own step.
  - colima was started for Linux dry runs of the CI job and stopped at the end.
  - Stop before T8 and update the notes.
- User decisions in S6:
  - No `Co-authored-by` trailer on commits (the user's edit of Working conventions, committed with these notes).
  - T4: the Liquid modules import names explicitly and keep re-exporting every embit class, function and constant through redundant aliases (`X as X`); standard library helpers and module objects are no longer re-exported (option 1 of 4; Specter DIY imports `ser_string` from `embit.liquid.psetview`).
  - Fold `dab3db7` (the fix of a regression in `77ccc97`) into `77ccc97`: now `f9c37c5`, followed by `677a6bd`.
  - Every script used for checks lives in this folder (`tools/`, `scratch/s6/`, `scratch/s7/`).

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
---- session 7 ----
5c50b41 util: give libsecp256k1 a buffer of its own for the last blinding factor   T5 review (defect, libsecp256k1)
6a95a53 util: check the arguments of pedersen_blind_generator_blind_sum()          T5 review (defect, libsecp256k1)
d31d930 descriptor: type derivation paths and keep KeyHash's parameter name        T5 part G
6a755fb slip39: declare the type of the share groups in recover()                  T5 part G
85f7eb8 util: let mypy accept the context kept on the libsecp256k1 object          T5 part G (user decision)
7eb13e2 pyproject: leave the Liquid modules' mypy errors unreported                T5 part H
0bf3378 ci: check src with mypy                                                    T5 part H / M8
59cac33 tests: fail backend tests instead of skipping them under EMBIT_REQUIRE_BACKEND  T7 / M10
f628db5 util: count S = (n - 1) / 2 as low on the pure-Python backend             T7 comparison (defect, BIP146)
b8248be util: accept only the recovery ids 0 to 3                                  T7 comparison (defect, libsecp256k1)
72ca397 util: return the recovery id of a compact signature through an int         T7 review (defect, libsecp256k1)
d39f5d6 util: refuse the key tweaks libsecp256k1 refuses on the pure-Python backend  T7 comparison (defect, BIP32)
c069e81 util: check a DER signature's length before reading it on pure Python      T7 comparison (defect)
c138558 util: refuse compact signatures with R or S of n or more on pure Python    T7 comparison (defect, libsecp256k1)
c6ce5d1 util: declare the argument types of secp256k1_ecdsa_signature_normalize()  T7 argtypes check (defect)
fa46eb3 util: refuse to negate an invalid secret on both backends                  T7 comparison (defect, libsecp256k1)
01f52a8 tests: compare the libsecp256k1 and pure-Python backends                   T7
877883b ci: test the libsecp256k1 backend                                          T7 / M10
badb60b ci: compile the modules f469-disco freezes with its mpy-cross              T9 / M11 (S8)
---- session 9 ----
3b67988 ci: build mpy-cross and test the backend on Python 3.10                    interpreter rule (user)
b1abe4f ci: check the Action pins on Python 3.10                                   interpreter rule (user)
911a6df ec: reject WIF private keys whose version byte is no network's             T8 coverage review (defect, Core)
03c66e1 tests: cover the range and stream type checks of compact                   T8 / M9
```

S5 tests:

- `84a4aec`: `test_parsing::test_script_size_is_bounded_while_parsing` (limit, limit + 1 and 4 × limit for `sh()`, `wsh()`, `sh(wsh())` and a Taproot leaf, with `stream.tell()` showing where parsing stopped; and the running count of every fragment and wrapper against its compiled size). CHANGELOG: Added (`MAX_TAPSCRIPT_SIZE`) and Changed.
- `bec3162`: `test_taproot::test_taproot_internal_key_and_merkle_root_fields`. Changed; `docs/api/psbt.md`.
- `3a2ee3b`: `test_parsing::test_psbt_keys_are_unique`. Changed; `docs/api/psbt.md`.
- `99bbcef`: `test_parsing::test_psbt_derivations_have_fingerprints` (also global xpubs). Changed; `docs/api/psbt.md`.
- `52dc88d`: `test_parsing::test_psbt_partial_signatures_are_der`. Changed; `docs/api/psbt.md`.
- `8e708f5`: `test_regressions::test_pubkey_coordinates_are_below_the_field_size` (the points (1, sqrt(8)) and (cbrt(−6), 1); p ≡ 7 mod 9, so a cube root is `pow(a, (p + 2) // 9, p)`; since S8 the coordinates are constants, as MicroPython 1.12 computes that root wrong). Changed.
- `0242374`: `test_parsing::test_witness_flag_needs_a_witness` (Bitcoin and Liquid, `parse()` and `read_vout()`). Fixed (round-trip class, as S1's Liquid entry); `docs/api/transaction.md`.

S6 tests:

- `3a389aa`: the harness, `tests/tests/test_fuzz.py` (23 targets); `README.md` documents `EMBIT_FUZZ_ITERS` and `EMBIT_FUZZ_SEED`.
- `77287e1`: `test_bip39::test_mnemonic_and_passphrase_are_not_normalized` (fails if either string is NFKD-normalized, checked with mutants; runs on MicroPython: the strings are escapes, the `unicodedata` check is skipped there).
- `781fbde`: `test_regressions::test_detect_version_of_an_empty_path`. Fixed.
- `f9c37c5`: `test_parsing::test_spent_output_index_is_checked` (PSBTv0 and v2, indexes 0, 1 and 0xffffffff, every accessor) and `test_psbtview::test_merged_scope_replaces_a_short_previous_transaction`. Changed; `docs/api/psbt.md`.
- `9b14c33`: `test_bindings::test_ecdh_binding_has_argument_types` (skipped without the library). Fixed.
- The lint and typing commits change no behaviour and have no test; their differential checks are in their bodies. Only `392ccaf` and `86cdca0` have CHANGELOG entries (Changed: the Liquid namespaces).

S7 tests:

- `5c50b41`: `test_bindings::test_blind_sum_does_not_change_its_arguments` (the caller's factors unchanged; the result balances inputs and outputs mod n). Fixed.
- `6a95a53`: `test_bindings::test_blind_sum_checks_its_arguments` (aborts the test process at the previous commit). Fixed.
- `f628db5`: `test_regressions::test_largest_low_s_is_valid` (with nonce k, the key (S k − z) / r signs with S = (n − 1) / 2; (n + 1) / 2 is refused when parsing or verifying). Fixed.
- `b8248be`: `test_bindings::test_recovery_ids_are_checked` (aborts at the previous commit). Fixed.
- `72ca397`: `test_bindings::test_recovery_id_is_returned_as_an_int` (checks the argtype; the old binding gave the right ids on little-endian hosts). Fixed.
- `d39f5d6`: `test_regressions::test_key_tweaks_are_checked`. Fixed.
- `c069e81`: `test_regressions::test_short_der_signatures`. Changed.
- `c138558`: `test_regressions::test_compact_signature_range`. Changed.
- `c6ce5d1`: `test_bindings::test_every_binding_declares_its_arguments` (every `_secp.secp256k1_*(` call in the module's source). Fixed.
- `fa46eb3`: `test_bindings::test_negating_an_invalid_secret`. Fixed.
- `59cac33`: `tests/tests/backend.py` (`skip_unless_backend()`) in `test_bindings`, `test_ecdh`, `test_liquid` and `test_threading`; `README.md` documents `EMBIT_REQUIRE_BACKEND`.
- `01f52a8`: `tests/tests/test_backend_parity.py` (7 tests, about 550 cases, 6.7 s with the library; at `59cac33` five fail and the recovery test aborts).
- The `test_regressions` tests run on MicroPython too: S8 ran the whole MicroPython suite at every commit on MicroPython 1.12 (f469-disco's unix build, its C `secp256k1`; the low-S test included), and the three pure-Python backend fixes with the shim on stock 1.12; `test_bindings` and the parity tests are CPython only and skip without the library. The typing, config and CI commits have no test; their checks are in their bodies.
- S8 changed the tests of `fe3369c`, `a28561d`, `14de528`, `2d989e9`, `a70e295`, `e46d69e`, `2279338`, `8ea3f86`, `84a4aec` and `8e708f5` so that they pass on MicroPython 1.12 (2 MB heap, 80 KB stack, no `BytesIO.tell()`, a wrong `pow(a, b, m)`); CPython runs them as before. Their bodies say how.

S9 tests:

- `911a6df`: `test_regressions::test_wif_prefix_is_checked` (the prefixes 00, 81 and ff, with and without the compression flag, through `from_wif()` and `wpkh()`; WIFs of 0x80 and 0xef still round trip). Fixed; `docs/api/ec/private_key.md`.
- `03c66e1`: `test_parsing::test_compact_range_and_stream_type` (`to_bytes()` of -1, -2^64, 2^64, 2^100 and 2^64 - 1; `read_from()` of a `StringIO`, a `TypeError` on purpose: the caller's mistake, not malformed input).
- Both run on MicroPython 1.12 too. The CI commits have no test; their checks (actionlint, the pin self-test, the backend job's steps on 3.10, the `micropython` job's steps from a fresh fetch with a `python3` trap on `PATH`) are in their bodies.

Pinned citation sources (copies in [`sources/`](sources)): Bitcoin Core `bitcoin/bitcoin@4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`, BIPs `bitcoin/bips@9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`, SLIP-0039 `satoshilabs/slips@dea491772f32b78a75c1190f2102037f1964fa81`, Elements `ElementsProject/elements@3c40bb994720616841715448cb9957ada984c556`, `trezor/python-mnemonic@b57a5ad7`, `trezor/python-shamir-mnemonic@4c63da0a`, and libsecp256k1 in the repository's submodule at `d9560e0`. S6 added BIP39's text and python-mnemonic's `src/mnemonic/mnemonic.py` (42 files in all); S7 added BIP146's text (43).

## Next steps, in order

1. **T8, coverage (M9)**, in progress: `branch = true` and `fail_under` in `pyproject.toml`, and behavior tests for gaps, invalid-input paths first. Baseline on Python 3.10 at `b1abe4f`: 78.45% line, 76.01% with branches; at `03c66e1`, 78.50% and 76.08% (`compact` 100%). `scratch/s9/missing.py COV.json MODULE...` lists a module's missing lines and branches (Tools, S9). One `tests:` commit per module; a defect found on the way gets its own fix commit first (as `911a6df`), then the user is asked.
   1. First, the `Witness.__hash__` fix (user decision): `script.Witness` overrides `EmbitBase.__hash__` with `hash(self.items)`, a list, so `hash(Witness(...))` always raises `TypeError` ("unhashable type: 'list'"), while equal witnesses compare equal (`EmbitBase.__eq__` compares `serialize()`). Drop the override, so a witness hashes its serialization as every embit object does, with a regression test and a Fixed entry; no Core/BIP applies, so the body cites Python's data model ("objects which compare equal have the same hash value", `object.__hash__`). Nothing in `src` hashes a `Witness` today.
   2. `ec` tests in `test_ecc.py` (runs on MicroPython): the 32-byte secret check (0, 31, 33 bytes); `wif()` with a network argument, and `from_wif()` round trips on the main and test networks, compressed or not, checked against `prefix + secret + flag` from `base58.decode_check()` (no WIF string typed in: constraint 8); `from_wif()` errors (31 or 34 key bytes, flag 02 or 00, the zero secret); `PrivateKey.verify()` and `schnorr_verify()`, true for its own signature and false for another message. Unreachable without forcing a hash of n or more: the two "Tweak is too large" raises and the 200-try grind limit; `ecdh()` needs the library (the pure-Python backend has no ECDH; `test_ecdh` covers it there). `ec` then reaches about 96.9% of its lines.
   3. `script` tests (`test_script.py`, which MicroPython runs, and `test_vectors_transaction.py`): `address()` of a script without one (empty, OP_RETURN, OP_1, a 19-byte program) raises `ValueError`; `Script` and, after the fix, `Witness` hash by value; `multisig()`'s bounds (m of 0, -1 or 17, n below m or above 16) and its script against `wsh(multi(...)).witness_script()`; `script_sig_p2pkh()` and `witness_p2wpkh()` rebuild the scriptSig and witness of each P2PKH and P2WPKH input of Core's `tx_valid.json` whose signature verifies; `script_sig_p2sh()` makes BIP141's single push of a witness program. `address()`'s last line is unreachable (`script_type()` returns `None` for any other script).
   4. Then bip32 (87.28, target 95), psbt (93.76), psbtview (90.62), descriptor/base (58.33, target 85), descriptor (82.05) and miniscript (77.47), invalid-input paths first.
   5. The backend gate: with `branch = true`, CI's `coverage report --include="*/util/ctypes_secp256k1.py" --fail-under=75` reads lines and branches together (72% at `877883b`, 78% line). Add tests of the ctypes Liquid bindings' invalid-input paths (`test_bindings`), or measure that gate without branches, and say which in the report.
   6. Last, one `pyproject:` commit: `branch = true` and `fail_under` = the achieved total minus 1. Raise this with the user first: pytest-cov applies coverage's `fail_under` to every pytest run (`pytest_cov/plugin.py` takes it when no `--cov-fail-under` is given), so subset commands such as M2's `pytest tests/tests/test_fuzz.py`, M5's and M12's would exit 1 on coverage unless run with `--no-cov`. With branches on, coverage's total mixes lines and branches (76.08% against 78.50% line).
   - 85% is likely not reached: `ctypes_secp256k1.py` (707 statements, 10% covered without the library) caps the pure-Python total near 90%, and 85% needs about 430 more covered lines, about 55% of the 769 uncovered lines outside it.
2. **T9 is done** (S8, `badb60b`; S9 builds its `mpy-cross` with Python 3.10, `3b67988`): the `micropython` CI job builds `mpy-cross` from f469-disco's micropython pin (MicroPython 1.12, `6bdf1b6`) and compiles the modules f469-disco freezes; see [`mpy-cross.md`](mpy-cross.md). The stretch goal ran locally: the MicroPython tests pass on 1.12 at every commit (State). Option for the report: a CI step that runs them, on f469-disco's unix build as `scratch/s8/build_mp112.sh` makes it (3 minutes).
3. **T10, "Errors and limits" in `docs/api/README.md`.**
   - The error contract, `compact.MAX_SIZE`/`read_size()`, and PSBTv2 counts bounded by it.
   - `MAX_MINISCRIPT_DEPTH` 16, `MAX_TAPTREE_DEPTH` 128, `base58.MAX_DECODE_LENGTH` 1000, `Multi.MAX_KEYS` 20 and `MultiA.MAX_KEYS` 999, `MAX_P2SH_SCRIPT_SIZE` 520, `MAX_P2WSH_SCRIPT_SIZE` 3600 and (S5) `MAX_TAPSCRIPT_SIZE` 329482, checked while parsing; miniscript numbers ≤ 2^31−1.
   - The BIP370/371 field rules, the control block bound, and (S5) the BIP174/371 rules now in `docs/api/psbt.md` (no key data, 32-byte Merkle root, unique keys, 4-byte fingerprint, DER partial signatures), public key coordinates below p, and the witness rule in `docs/api/transaction.md`.
   - S4: descriptor checksums (`check_checksum()`), and bech32 addresses limited to the HRPs of `embit.networks.NETWORKS`. `docs/api/descriptor/README.md` is an empty stub.
   - S6: an output index past `non_witness_utxo` raises `PSBTError` in the UTXO accessors (in `docs/api/psbt.md`); the Liquid modules' namespaces (CHANGELOG); `detect_version()` for an empty path (CHANGELOG).
   - S7: the secp256k1 backends raise `ValueError` for invalid secrets, tweaks, recovery ids, compact and DER encodings and blind sum arguments, on both backends; the LOW_S bound, S ≤ (n − 1) / 2; `EMBIT_REQUIRE_BACKEND` is in `README.md`.
   - S9: a WIF private key's version byte must be a network's (`ECError`, `docs/api/ec/private_key.md`).
   - The harness docstring describes the contract inline; once this section exists, it may point to it.
4. **T11 and the final report** (`HARDENING_PROMPT.md`, section 9): M1–M13 from a fresh clone. Decide what the branch carries upstream: this folder is committed on it.
5. Bring the S7 items of `HARDENING_PROMPT.md` section 7 to the user with the report; none blocks T8 to T10.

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
- `raise ... from None` inside `except` blocks in `src`: MicroPython v1.29 prints "Warning: exception chaining not supported" for any other cause where `MICROPY_WARNINGS` is on (`py/vm.c`, `MP_BC_RAISE_FROM`). S1's `from e` in `psbt.py` (`bd639f7`) changed too. S8: MicroPython 1.12, which f469-disco runs, prints it for `from None` too; its STM32F469DISC board has no `MICROPY_WARNINGS` and prints neither (`6a8e1c4` says so).
- B905 is ignored project-wide (MicroPython's `zip()` takes no keyword arguments, checked on the unix port, v1.29.0 and, in S8, 1.12); the backend's F403 moved from an inline file-level `noqa` to `per-file-ignores`, with its reason.
- `embit.misc` tests `if not TYPE_CHECKING and sys.implementation.name == "micropython":` with `TYPE_CHECKING = False` defined there: no `typing` import, and mypy checks the CPython branch. The operand order matters (mypy's reachability evaluates `and` from the left). The Liquid modules keep their own MicroPython test; part H's override covers them.
- Untyped values a function returns go through typed locals (`res = stream.write(...)  # type: int`), not through parameter annotations or casts: no signature changes. Variables are typed with `# type:` comments, never annotations: f469-disco freezes embit with the mpy-cross of MicroPython 1.12, which can't parse `x: T = v`, `self.x: T = v` or `NAME: T`.
- `HDKey.key` is `ec.PrivateKey | ec.PublicKey`, narrowed with `isinstance` (section 7 item).
- Defects found by the type review got their own fix commits before the typing commit of the same file (`781fbde`, `f9c37c5`, `9b14c33`). The output index check raises `PSBTError` in the accessors and leaves parsing as it is; Core's rejection while parsing is a section 7 decision.
- `_output_total` starts at 0 (`_output_digests` marks the output pass as done), and `_verify_inputs()` refuses missing facts instead of iterating over a default (fail closed).

### S7:

- User: see State (the blind sum's argument checks and every defect of the backend comparison fixed, each in its own commit; `# type: ignore` for `secp256k1.ctx` and `KeyHash.parse_key()`; M10 in two CI steps; colima for dry runs).
- A defect the type review or the comparison finds gets its own commit before the typing, test or CI commit of the same area, as in S6; defects found while preparing a commit (recovery id output, normalize argtypes, negation) were reported after their commits.
- Tests of the active backend's behavior go in `test_regressions` (gate on pure Python, the backend job on libsecp256k1, MicroPython); tests that need both backends by name, or whose result on MicroPython's C module is unknown (negation, recovery ids), go in `test_bindings` (CPython only, skipped without the library).
- New `ValueError` messages repeat the ctypes binding's ("Failed to tweak the secret", "Failed parsing compact signature"), so both backends raise the same text.
- CHANGELOG: aborts, crashes, over-reads and wrong results under Fixed; `IndexError` → `ValueError` and newly refused input under Changed, as for S1's `ec.Signature.parse()` entry.
- The backend comparison passes only structures a backend made: libsecp256k1 doesn't check hand-made ones (an all-zero public key aborts). Mutated signatures are judged by parsing and verifying together, which covers the documented DER difference (high S, out-of-range numbers).
- The MicroPython shim is generated from `src` (`scratch/s7/make_mpshim.py`); the S5 copy had missed `8e708f5`.
- Typing commits: `tools/astsame.py --annotations` (the AST without annotations is unchanged) plus MicroPython runs of the changed code.
- The CI backend job uses Python 3.13 (S9: 3.10 since `3b67988`, the user's interpreter rule), runs both test steps with `-q -rs` (pytest 9.0.3 shows subtests and their skips only with `-q`), installs the library as `secp256k1/README.md` says, and gates the ctypes module's line coverage at 75%; the package job waits for it.
- Liquid findings of S7 (field sizes, negation results) are recorded for decision, not changed: Liquid is in scope for parser robustness, and these touch Elements field rules and Liquid feature code.

### S8:

- User: see State (the type-comment fix folded in, MicroPython 1.12 as the reference, tests fixed for 1.12, no trailers, the harness kept here).
- MicroPython 1.12 (f469-disco's micropython pin `6bdf1b6`) is the reference for M11 and for every MicroPython check; v1.29.0 results in older notes and `↳` lines are history. The runtime is f469-disco's unix build with its `secp256k1`, `hashlib` and `hmac` usermods (`scratch/s8/build_mp112.sh`); the stock 1.12 port, with the pure-Python shim, only for the pure-Python backend's tests.
- Device stack: the 32 KB build stands for STM32F469's 16 KB on 32 bits, as in S1. At `MAX_MINISCRIPT_DEPTH` two walks overflowed it on 1.12, `len()` of an `and_v` chain and `compile()` of a wrapper chain; `2d989e9` now takes a frame less per level in both (`len_args()` loops, wrappers call `self.arg.compile()`), with the same compiled scripts.
- Tests that MicroPython runs: sizes shrink under `MICROPYTHON` (`test_parsing.py`) or `sys.implementation.name` (50 KB strings, 1,000 levels, a 16-level tree), and cases that can't fit its 2 MB heap with the tests loaded are CPython only (999-key `multi_a()`, scripts at the P2WSH and Tapscript limits); the CPython cases are unchanged. Helpers read positions with `seek(0, 1)` and ask `BytesIO` for no more than it holds; the pubkey test's curve points are constants.
- `hashes.py`'s comment: stock MicroPython has no `hashlib.new()`; f469-disco's has one, so the firmware takes the C ripemd160.

### S9:

- User: see State (the interpreter rule, CI on Python 3.10 but the `tests` matrix, the leftovers deleted, the `-stock` builds allowed, the `Witness.__hash__` fix, the stop after `03c66e1`).
- The gate checks the interpreters before anything else and refuses to run otherwise: `py310` and `.venv` report 3.10, so do the pre-commit environments under `embit-hardening/pre-commit`, `micropython` imports f469-disco's `secp256k1` and reports 1.12, `mpy-cross` emits mpy v5. On 3.10, black warns once per run that it can't parse code formatted for 3.14 (`requires-python` makes py314 a target); CI's lint job, also on 3.10, gets it too.
- Commits use a pre-commit cache of their own (`PRE_COMMIT_HOME`): the shared one's black environment was built with Homebrew's 3.15, and pre-commit only builds a new one, with the interpreter that runs it, where none exists.
- MicroPython's build gets `PYTHON=` a 3.10 interpreter locally (`build_mp112.sh`) and in CI (`3b67988`); a clean rebuild with fake `python` and `python3` first on `PATH` never called them.
- `911a6df`: unknown WIF prefixes are refused after the length and compression flag checks, so the inputs those refuse keep their messages; "Wrong WIF prefix" follows the existing "Wrong WIF …" messages. CHANGELOG under Fixed: the parsed key didn't round trip (`wif()` raised `TypeError`). Bitcoin Core accepts only its own chain's prefix; embit keeps any prefix of `embit.networks.NETWORKS` (0x80, 0xef; Liquid's are the same).
- T8 tests check behavior against independent data or properties, never a vector typed in (constraint 8): WIFs against the payload `base58.decode_check()` returns, builders against Core's `tx_valid.json`. A `TypeError` for a text stream is pinned on purpose: it is the caller's mistake, not malformed input.

## Decisions needed (report; ask the user when one blocks work)

- The `HARDENING_PROMPT.md` section 7 items: BIP39 NFKD; the submodule URL check in `package-content-verification.yml:49`; witness versions 2–16 in `address_to_scriptpubkey` (BIP350's vectors pin it with strict skips; Core also accepts P2A).
- Uppercase `H` as a hardened marker (accepted on purpose, `aaa2ac7`; BIP380 lists it as invalid; strict skip in `test_vectors_descriptor.py`).
- `sh`/`wsh` multipath strictness against BIP389.
- No miniscript sanity checks (Core `IsSane()`).
- `231b954` changed the address of non-ranged descriptors with a fixed path after an xpub.
- A ranged descriptor's `script_pubkey()` is a template built from the keys as written.
- Depth 16, and taptree depth 128 against the MicroPython stack. S8, MicroPython 1.12 with 32 KB: every operation fits at depth 16 (`2d989e9`); a tree fails from 30 levels when parsed and 20 in `str()`, far below 128.
- S8: `multi_a()` with a few hundred keys doesn't fit MicroPython 1.12's 2 MB heap: the parsed keys fragment it, and the compiled script finds no contiguous block (at `master` too: it parses 858 keys but fails in `str()` from about 200 and in `script_pubkey()` from about 290; since `84a4aec` parsing compiles the leaf, so it fails from about 290). Recorded, not changed.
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
- S7 (details in `HARDENING_PROMPT.md` section 7):
  - An all-zero internal public key aborts the ctypes bindings that load it (libsecp256k1 `ARG_CHECK`); recommend documenting that internal structures come from the backend.
  - The ctypes `ecdh()` raises `RuntimeError` for an invalid scalar (unreachable through `PrivateKey.ecdh()`; `test_ecdh` pins `RuntimeError` for a failing custom hash).
  - ctypes takes integers outside [0, 2^64) modulo 2^64 (`pedersen_commit()` and others).
  - Liquid: `liquid/descriptor.py` discards the results of `ec_privkey_negate()`/`ec_pubkey_negate()` (copies on CPython; MicroPython's module semantics unknown); PSET output assets and input blinding factors parse at any length.
- The M5 result for `tr()` (decided: no cap; report as not reached).
- Whether this folder goes upstream with the branch (T11).

## Sources

[`sources/README.md`](sources/README.md) maps every file to its upstream URL at the pinned commit; `cd hardening-notes/sources && shasum -a 256 -c SHA256SUMS` checks all 43. The repository's test vectors are separate, under `tests/tests/data/vectors/` (with their own `README.md`).

## Tools

Run everything from the repository root.

- [`gate.sh`](gate.sh): `bash hardening-notes/gate.sh`. It checks the interpreters first (Interpreters): `py310` and `.venv` must be Python 3.10, and so must the pre-commit environments under `hardening-notes/embit-hardening/pre-commit`; `micropython` must be the custom 1.12 build and `mpy-cross` 1.12's. Then black 26.3.1 from `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py310`, MicroPython 1.12's `mpy-cross` on the changed `src` files, and, in parallel, pytest on `py310` and the MicroPython tests on 1.12. On 3.10, black warns once per run "Python 3.10 cannot parse code formatted for Python 3.14": `requires-python = ">=3.10"` makes py310 to py314 its targets, and it warns whenever the newest target is above the running Python (`_target_versions_exceed_runtime()` in black 26.3.1). CI's lint job, also on 3.10, gets the same warning, and embit has to parse on 3.10 anyway, so ignore it; never run black on another Python to silence it. It would ignore `tests/tests/test_fuzz.py` while untracked; the harness is committed since `3a389aa`, so the gate runs it.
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
  - `scratch/s5-probes/`: `mp_depth.py` (MicroPython stack depth on `mp112/bin/micropython` or `micropython-32k`, with `MICROPYPATH=<tree>/src`), `mpshim/` (embit's pure-Python secp256k1 as a top-level module, with `_reverse64` rewritten without step slices, and an `hmac` stub, for `mp112/bin/micropython-stock`, the custom 1.12 build's stock port), `capture.py`.
  - S6 (`scratch/s6/`; data in `hardening-notes/embit-hardening/s6`): `desc_eval_script.py OUT` (as `desc_eval.py`, plus the script of each parsed descriptor; run `desc_gen.py N` first); `utxo_gen.py N` (the harness's PSBT corpus plus N mutants, `s6/utxo_corpus.pkl`), then `utxo_eval.py OUT` (`utxo`, `script_pubkey`, `is_taproot`, `PSBT.utxo(i)`, both `fee()` paths) and `view_eval.py OUT` (PSBTView `fee()` both ways, `verify()`, `sighash(0)`, `sign_with()` both ways). Run each in both trees (`PYTHONPATH=<tree>/src`) and `cmp` the outputs.
- Namespaces and docstring-only changes (`tools/`, S6): `PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/tools/nsdump.py OUT.json` in both trees, then `nsdiff.py BEFORE.json AFTER.json` (the public names of every embit module: gone, new, rebound); `astsame.py REV FILE...` (is each file's AST, docstrings removed, the same at REV and in the working tree?).
- "Fails without the fix": `PYTHONPATH=hardening-notes/embit-hardening/head/src .venv/bin/python -m pytest -q --no-cov -p no:cacheprovider <tests>` with the worktree at the previous commit. `PYTHONPATH` takes precedence over the editable install. If the new test imports a new name, the module fails to import there; show the behaviour with a scratch script too.
- Mutation checks: copy `src` to `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s5/mut`, remove one condition with a small Python replace, run the test with `PYTHONPATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/s5/mut`; or monkeypatch and run the `TestCase` with the stdlib runner.
- M13: `.venv/bin/python -m build --sdist --wheel --no-isolation --outdir hardening-notes/embit-hardening/dist && .venv/bin/python tools/verify_package_artifacts.py --dist-dir hardening-notes/embit-hardening/dist` (the repository's `tools/`, not this folder's).

- S7 (`tools/`): `astsame.py --annotations REV FILE...` also drops annotations before comparing (typing commits); `mypycount.py [PYTHON]` (PYTHON: a Python 3.10, by default the one running it) counts mypy's errors in and outside `liquid/`, with `pyproject.toml` as it is and with the `embit.liquid` override removed (a temporary copy passed with `--config-file`); run it from the repository root.
- S7 (`scratch/s7/`; data in `hardening-notes/embit-hardening/s7`), with `DYLD_LIBRARY_PATH` set to the `secp-lib` folder:
  - `parity_probe.py [N] [SEED] [FUNCTION]`: both backends function by function on seeded valid, boundary and invalid inputs; lists each kind of difference (a third argument prints one function's cases). Calls that can reach an `ARG_CHECK` run in subprocesses. At `877883b` only the documented DER class is left (high S, out-of-range numbers).
  - MicroPython: `make_mpshim.py [SRC]` rebuilds `scratch/s5-probes/mpshim/secp256k1.py` and `_shimkey.py` from `src` (run it before MicroPython runs that use the pure-Python backend); `mp_regressions.py test_name...` runs `RegressionTest` methods on `mp112/bin/micropython-stock` with the shim. Its docstring gives the command (from outside the repository root).
  - `ci_backend_dryrun.sh`: the backend CI job's steps in an Ubuntu 24.04 container (Environment). Disabled since S9: it runs Ubuntu's Python 3.12 and uv's 3.13 (Interpreters).
- S8 (`scratch/s8/`; builds in `hardening-notes/embit-hardening/mp112`, data in `hardening-notes/embit-hardening/s8`). Each script's docstring or header gives the command; run the MicroPython ones from outside the repository root (`cd /tmp`), as its `secp256k1/` C directory shadows MicroPython's module.
  - `build_mp112.sh`: MicroPython 1.12 from f469-disco's pins into `mp112/bin`: `mpy-cross`, `micropython` (f469-disco's unix build with its crypto usermods, nothing frozen; 80 KB stack, 2 MB heap), `micropython-32k`, and the stock port as `micropython-stock` and `micropython-stock-32k`. `patches/unix-port.patch` is applied to the checkout. Every make gets `PYTHON=` the `py310` interpreter (MicroPython's generators default to `python3`, Homebrew's 3.15 here); S9 rebuilt all five from scratch that way, with fake `python` and `python3` first on `PATH`, and nothing called them.
  - Tests on 1.12, as the gate runs them: `cd tests && MICROPYPATH=$PWD/../src:$PWD ../hardening-notes/embit-hardening/mp112/bin/micropython ./run_tests.py` (stops at the first failure). `mp_suite.py [module] [test...]` runs every test and goes on past failures; naming tests prints their tracebacks.
  - `percommit.sh RANGE [WORKERS]`: at every commit of RANGE, the MicroPython tests on 1.12, pytest, and the 1.12 `mpy-cross` on the frozen modules, in parallel worktrees (about 35 minutes for `master..HEAD` with 6).
  - Stack: `mp_depthscan.sh <micropython> <tree>/src "<op>" [START]` with `mp_depth_ops.py` (the largest depth an operation survives, limits lifted, one process per depth); `mp_maxdepth.py` (every operation on the deepest descriptor of each shape the parser accepts).
  - Heap and time: `mp_megabytes.py N` (the long-string cases of `test_megabyte_strings_are_bounded`), `mp_multi_a.py N` (how many `multi_a()` keys parse and compile).
  - `mp_facts.py`: the 1.12 behaviour S8's bodies cite (no `BytesIO.tell()`, `zip(strict=)`, `raise ... from None`, `hashlib`, `random`, `os.urandom`); run it on `micropython` and `micropython-stock`.
  - The pure-Python backend on stock 1.12: `.venv/bin/python hardening-notes/scratch/s7/make_mpshim.py <tree>/src`, then `scratch/s7/mp_regressions.py` with `mp112/bin/micropython-stock` instead of `micropython`. `make_mpshim.py` rewrites the committed shim; restore it with `git checkout hardening-notes/scratch/s5-probes/mpshim` afterwards.
- S9 (`scratch/s9/`; data in `hardening-notes/embit-hardening/s9`):
  - `missing.py COV.json MODULE...`: a module's missing lines and partial branches from a coverage JSON report, grouped by function, with their source (T8). Make the report with the M9 command and `--cov-report=json:COV.json` (its docstring gives the command).
  - `wif_prefixes.py OUT`: what `PrivateKey.from_wif()` and a `wpkh()` descriptor make of every WIF version byte, in four forms (32 bytes, 33 with the flag 01 or 02, 31) and with a valid and a zero secret; run it in both trees (`PYTHONPATH=<tree>/src`) and diff the outputs (`911a6df`).

## Environment

Prerequisites: uv (0.13.12 in S9) and its Python 3.10.22, the only CPython allowed (Interpreters); Apple clang 21 and make for libsecp256k1 and MicroPython; git and curl; the repository's `.venv` (see State).

`hardening-notes/embit-hardening/` and `hardening-notes/embit-vectors/` are git-ignored and not part of the commits. Recreate them if missing from the repository root, in this order (S9 ran the `py310` and `build_mp112.sh` lines; the quiet flags hide setuptools' license warnings):

```sh
mkdir -p hardening-notes/embit-hardening/mpy-out hardening-notes/embit-hardening/s4 hardening-notes/embit-hardening/s5 hardening-notes/embit-hardening/s6
d=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py310; uv venv -q --python 3.10 $d && uv pip install -q --python $d/bin/python pip && $d/bin/python -m pip install -q --require-hashes -r constraints-dev.txt && $d/bin/python -m pip install -q --no-deps -e .
bash hardening-notes/scratch/s8/build_mp112.sh
make -C secp256k1 && mkdir -p hardening-notes/embit-hardening/secp-lib && cp secp256k1/build/libsecp256k1_darwin_arm64.dylib hardening-notes/embit-hardening/secp-lib/libsecp256k1.dylib
mkdir -p hardening-notes/embit-vectors && cp -R hardening-notes/sources hardening-notes/embit-vectors/dl && .venv/bin/python hardening-notes/tools/descvec.py hardening-notes/embit-vectors/dl/bitcoin-bips
```

- The repo `.venv` is Python 3.10.22 (see State); use it for ruff, mypy, build and the scratch scripts, and never recreate it. The commit hook runs pre-commit with it.
- The ctypes backend: `DYLD_LIBRARY_PATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/secp-lib` (plus `EMBIT_REQUIRE_BACKEND=1`).
- MicroPython 1.12 as f469-disco runs it (S8): `bash hardening-notes/scratch/s8/build_mp112.sh` (about 3 minutes; Tools, S8). Its prerequisites are the same clang and make and the `py310` venv, whose Python 3.10 it passes to make; f469-disco's own `make unix` also needs SDL2 for the display, which this build leaves out. Once the checkout exists, a clean rebuild takes about 30 s.
- MicroPython v1.29.0 (S5 to S7) and `mpy-cross` from PyPI are not allowed (Interpreters). S9 deleted their leftovers from `hardening-notes/embit-hardening/`: `micropython/` (a v1.29.0 clone with its builds), `tools/` (a Python 3.13 venv with `mpy-cross` 1.29.0), `mpy-cross-mac.txt` (that wheel's pin) and the 3.13 and 3.15 coverage files.
- actionlint 1.7.12, for the CI tasks (T4, T7, T9), checked against the sha256 published with the release: `cd hardening-notes/embit-hardening && curl -sSfLO https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz && echo "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f  actionlint_1.7.12_darwin_arm64.tar.gz" | shasum -a 256 -c && tar xzf actionlint_1.7.12_darwin_arm64.tar.gz actionlint`. Run `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/actionlint` from the repository root; it reports nothing at `9be1aef` (S5 ran this recipe). The linux_amd64 tarball's sha256 is `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8`.

- colima 0.10.3 and the docker CLI (Homebrew) run Linux containers for CI dry runs: `colima start --cpu 4 --memory 4` (the first start creates the VM; S7 left it stopped), `colima stop` afterwards. A container runs Python 3.10 only, like everything else (Interpreters). The backend job's dry run, `scratch/s7/ci_backend_dryrun.sh`, is disabled since S9: it bootstraps uv with Ubuntu 24.04's Python 3.12 and runs uv's 3.13. The job itself runs on 3.10 since `3b67988`; to bring the dry run back, install uv from its release binary (checked against the published sha256) instead of Ubuntu's python3, and use `--python 3.10`. In S7 it ran as `docker run --rm --platform linux/arm64 -v "$PWD":/src:ro ubuntu:24.04 bash /src/hardening-notes/scratch/s7/ci_backend_dryrun.sh` from the repository root (about a minute, native; `--platform linux/amd64` emulates the runner's x86_64 with qemu: about 7 minutes, the link can crash (`collect2`), and the 1 s timing test fails, about nine times slower), cloning `HEAD` and the submodule from the mount (it sets `protocol.file.allow`).
- CI lint job replay (S7): a Python 3.10 venv with only `constraints-dev.txt` installed (`uv venv --python 3.10 hardening-notes/embit-hardening/ci-lint`, then pip with `--require-hashes`), running `black --check --diff src tests`, `ruff check src` and `mypy src` in a clean worktree of the commit; removed at the end of S7.

## Working conventions

- **Interpreters: Python 3.10 and the custom MicroPython 1.12 build only** ([Interpreters](#interpreters)). Run Python by path, never as `python` or `python3`; commit with `PRE_COMMIT_HOME=$PWD/hardening-notes/embit-hardening/pre-commit`.
- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core, Elements, the BIP or libsecp256k1 at a pinned commit, quoting the exact text. DO NOT add the trailer `Co-authored-by: ...`.
- If a vector or the fuzz harness exposes a bug, commit the fix first (with its own regression test and CHANGELOG entry), then the tests or harness commit.
- **After every commit, ask the user with the ask_user tool whether to stop (and update the notes) or continue.**
- **This folder is versioned on the branch.** Notes changes (this file, `HARDENING_PROMPT.md`, tools, scratch scripts, drafts) go in their own commit, `hardening-notes: <imperative summary>`, never inside a fix or tests commit, and a fix commit never touches this folder. Commit the notes when a session stops. The pre-commit hook runs black on staged Python files, here too: format scripts with `hardening-notes/embit-hardening/py310/bin/python -m black` before committing them.
- CHANGELOG: stricter parsing goes under `### Changed`; wrong results (including values that don't round-trip) under `### Fixed`; new public names under `### Added`. There are two `### Fixed` headings (`[Unreleased]` and 0.8.1), so anchor edits on the preceding line. Test-only and notes commits have no entry.
- Stage by path (`git add <files>`), never `git add -A` or a blind `git add -u` (it would mix notes changes into a code commit). Check `rtk proxy git diff --cached --name-only` before every commit.
- **Write the commit message file and run `git commit` sequentially, never as parallel tool calls.** Keep drafts in `drafts/` or outside the repository; delete drafts once they are committed.
- Use `rtk proxy git …` whenever git output is read by a program. rtk reformats git output.
- `rtk grep` silently prints nothing for patterns with `|` alternation; use the grep tool or `/usr/bin/grep -E`.
- pytest collects module-level functions named `test_*` in test files; name helpers otherwise. Import only functions and constants from other test modules (the harness imports `vectors`, `load_json`, `LISTS`, `ROOT` and the loaded vector sets), never `TestCase` classes.
- Parallel `edit` and `view` calls on one file can race; re-read with a separate call. An `edit` whose `old_str` is an anchor line removes that line unless `new_str` repeats it.
- Never chain `git stash push`/`pop` after a command that can fail, and never pop without confirming the push created a stash. Use the worktree + `PYTHONPATH` method instead.
- Modules imported by `tests/tests/__init__.py` also run under the MicroPython unittest shim (`tests/unittest.py`): use only its assert methods (no `assertLessEqual`), avoid `bytes.hex()`, guard CPython-only imports. `test_fuzz.py` and `test_vectors_*.py` are CPython-only.
- S8: those tests must pass on MicroPython 1.12 (the gate runs them): no f-strings or variable annotations, no `BytesIO.tell()` (use `seek(0, 1)`), no `int.bit_length()` or step slices on bytes, and don't trust its `pow(a, b, m)` with large numbers (precompute). Its unix port has a 2 MB heap and an 80 KB stack: build large inputs one at a time, release big objects before the next case, and shrink sizes under `MICROPYTHON`; a test that only fits CPython says why.
- Vector tests: one `subTest` per vector; strict skips; a count check that every vector of a file was read.
- For parser and sighash changes, run a differential check (the PSBT tools, the S4/S5 scratch scripts) and explain every difference.
- A compile before `verify()` can raise on invalid miniscript (`multi_a(1)`); exact size checks belong after the type checks.
- `.git-blame-ignore-revs` lists `6d208d2`. Update it if history is ever rewritten before that commit.
- S6: when a fix changes the exception an accessor raises, grep `src` for handlers of the old type (`except IndexError`): PSBTView's scan relied on one (the regression folded into `f9c37c5`). For a change to PSBT accessors, run the PSBTView differential (`scratch/s6/view_eval.py`) as well as the PSBT one.
- `ruff check` exits 1 when it reports anything: don't chain `&&` after it when the command must go on.
- mypy and MicroPython, run from the repository root, see the libsecp256k1 `secp256k1/` directory as a namespace package: mypy typed `import secp256k1` as an empty module, and the MicroPython probes must run from another directory.
- Annotations: only in signatures, where CPython 3.10 evaluates them (builtin generics and `X | None` are fine) and MicroPython ignores them; quote anything else. Variables (locals, `self.x`, class attributes) are typed with `# type:` comments: MicroPython 1.12 can't parse a variable annotation (S8). No `typing` import at runtime.
- Rewrite history only when the user asks: rebuild the commits in the scratch worktree (cherry-pick, `commit --amend -F`), check that the new tip's tree equals the old one and that the suite passes at each rewritten commit, then move the branch with `git update-ref <ref> <new> <old>`. No stash; the user's uncommitted edits stay untouched.
- S7: in a worktree, `git -C <worktree> checkout HEAD` means the worktree's own HEAD; pass the main repository's hash (`git rev-parse HEAD`).
- S7: don't edit a script while a shell or a container still runs it: bash reads scripts as it goes.
- S7: pytest 9.0.3 leaves subtests, and so the vector strict skips, out of its summary at the default verbosity; `-q` shows them and `-q -rs` lists them.
- S7: a call that reaches a libsecp256k1 `ARG_CHECK` aborts the process (the default illegal callback); probe such calls in subprocesses. Showing such a fix "fails at the previous commit" means the test process aborts.
- S7: the pre-commit hook moves unstaged changes to its own patch file during a commit and restores them; it doesn't use `git stash`.
- S8: a change to a recursive walk (miniscript, taptree) gets `scratch/s8/mp_maxdepth.py` on `micropython-32k`: every operation at the depth limit must work there.
- S8: when history is rewritten, run `scratch/s8/percommit.sh master..<new tip>` and remap the short hashes this folder and the commit bodies cite to the new commits (same subject), in commit order.
- S9: a defect found while adding coverage tests gets its own fix commit before the tests of its module (`911a6df` before the `ec` tests), as in S6 and S7. A defect outside malformed input (`Witness.__hash__`) goes to the user first; when no Core, Elements, BIP or libsecp256k1 text applies, the body cites the Python reference instead (user decision).
- S9: commit message drafts go to the session folder, outside the repository, and are deleted after the commit.
