# Task: harden `embit` against malformed input and lock it in with measurable gates

You are working in the `embit` repository (Python package in `src/embit`). Work autonomously. Measure first, fix with tests, commit in small steps, and finish with a metrics report.

## 1. Context

- `embit` is a minimal Bitcoin library for **MicroPython** (hardware wallets such as Specter DIY) and **CPython 3.10+**. It must stay small, dependency-free at runtime, and easy to audit.
- **Threat model:** the library runs on an air-gapped signer that holds the seed. Anything that comes from the host is attacker-controlled: PSBTs and PSETs (often streamed from an SD card via `PSBTView`), transactions, descriptors and miniscript, xpubs, addresses, mnemonics and shares.
- **The robustness goal on malformed input:**
  1. Raise a documented error type. Never `IndexError`, `TypeError`, `OverflowError`, `KeyError`, `AttributeError`, `RecursionError` or `RuntimeError`.
  2. Never hang, recurse without bound, or request unbounded memory.
  3. Never return a silently wrong result, such as `None` or a malformed script.
- PSBT signing and verification were hardened recently (see `git log`, `docs/api/psbt.md`). Treat that logic as stable. Add regression tests only. Do not redesign it.
- Read first:
  - `README.md`, `docs/api/psbt.md`, `SECURITY.md`, `CHANGELOG.md`.
  - `.github/workflows/ci.yml`, `pyproject.toml`, `secp256k1/README.md`.
  - `tests/tests/test_parsing.py`. Reuse its `SequentialStream` and `TrackingStream` helpers.
  - `git log --oneline -40`.

## 2. Hard constraints

1. **MicroPython compatibility**
   - No new runtime dependencies.
   - No runtime `typing` import. Annotations are fine.
   - No `dataclasses`, `enum`, `zip(strict=...)` or `functools` caching.
   - No new stdlib imports in `src/` unless guarded by `try/except ImportError` with a fallback.
   - Avoid multiple inheritance from two built-in exception types.
   - Gate: every file under `src/embit` compiles with `mpy-cross` (section 4, metric M11).
2. **Public API stays source-compatible.** No renamed or removed public names. No changed function signatures, except adding optional keyword arguments.
3. **Exception changes are allowed only for malformed input.**
   - A new error class subclasses the most specific existing one (`PSBTError`, `TransactionError`, `HDError`, `DescriptorError`, `ECError`, `EmbitError`) or `ValueError`.
   - List every change of raised type in `CHANGELOG.md` under `## [Unreleased]`.
4. **Do not change these outputs for valid input:** key or seed derivation, sighashes, signatures, addresses, or serialization.
   - Stricter parsing is allowed only where Bitcoin Core or the relevant BIP rejects the input. Cite the source in the commit body.
5. **Do not touch** the `secp256k1/secp256k1-zkp` submodule pointer, `.gitmodules`, release workflows or `RELEASING.md`.
6. **Git**
   - Work on a new branch `hardening/hardening-robustness-new`. Do not push or open PRs.
   - Commit style matches history: `area: imperative lowercase summary` (e.g. `psbt, psbtview: ...`), with a body that explains why.
   - One logical change per commit. A fix and its regression test go in the same commit. The test suite passes at every commit.
7. **No metric gaming**
   - Do not blanket-wrap entry points in `try/except Exception`. Fix each crash at its site.
   - Do not add `# pragma: no cover`, new coverage `omit` entries, or lowered thresholds.
   - Do not delete or weaken existing tests.
   - Every `# noqa` and `# type: ignore` names the code and gives a one-line reason. At most 15 new `# type: ignore` in total.
8. **No invented data.** Test vectors must come from the upstream source files (section 6, task T6). If you cannot download them, skip that task and say so. Never type vectors from memory.

## 3. Verified baseline (`dev` @ 12c39b5, 2026-11-23)

| Item                                                                       | Baseline                                                                                                                                                                                                              |
| -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pytest`                                                                   | 180 passed, 17 skipped. All skips are ctypes backend tests (ECDH, Liquid/ZKP, bindings, threading).                                                                                                                   |
| Line coverage (`liquid/` omitted)                                          | 75% total. `ctypes_secp256k1.py` 10%, `py_secp256k1.py` 57%, `util/key.py` 70%, `miniscript.py` 72%, `descriptor.py` 76%, `taptree.py` 78%, `bip32.py` 81%, `psbtview.py` 89%, `psbt.py` 91%. Branch coverage is off. |
| `ruff check src`                                                           | 242 errors: F405 135, E501 24, B007 22, F401 13, B006 12, E741 10, E722 5, … Ruff is disabled in CI (TODO in `ci.yml`).                                                                                               |
| `black --check src tests`                                                  | 24 files would be reformatted. Not in CI.                                                                                                                                                                             |
| `mypy src`                                                                 | 256 errors. `liquid/` has 134; the rest are mostly `psbt.py` 43, `ec.py` 30, `bip32.py` 21, `psbtview.py` 16, `miniscript.py` 14. Not in CI.                                                                          |
| CI backend                                                                 | The submodule is never built in CI, so only the pure-Python backend is tested.                                                                                                                                        |
| Mutation-fuzz probe, ~15 s per target, allowed = `EmbitError`/`ValueError` | `PSBT.parse`: 1,919 / 57k unexpected. `PSBTView`: 9,998 / 65k. `Transaction.parse`: 109,795 / 1.33M. `Descriptor.from_string`: 97 / 131k. `HDKey.from_string` and `address_to_scriptpubkey`: 0.                       |

### Known defects to fix, each with a regression test that fails on baseline

| #   | Defect                                                                                                                                                                                                                                         | Where                                                                                                                 |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| D1  | `OverflowError` when a CompactSize length exceeds `sys.maxsize`. There is no upper bound on length-prefixed reads, so a crafted length can request huge allocations on `FileIO` or MicroPython streams.                                        | `script.py:71`, `psbt.py:114` (`read_string`), `psbt.py:122` (`skip_string`), `psbtview.py:662`, `transaction.py:399` |
| D2  | `compact.read_from` raises `RuntimeError` instead of a documented error type. It also accepts **non-canonical** CompactSize, e.g. `fd0100` → 1, which Bitcoin Core rejects.                                                                    | `compact.py`                                                                                                          |
| D3  | `TypeError` when a PSBTv2 output lacks a required field, because `get_value` returns `None` and the result goes into `int.from_bytes`.                                                                                                         | `psbtview.py:737`, `script.py:64`                                                                                     |
| D4  | `IndexError` in `HDKey.read_from` on short input (`stream.read(1)[0]`).                                                                                                                                                                        | `bip32.py:113-118`                                                                                                    |
| D5  | `IndexError` on an empty derivation element such as `xpub…/0//1`.                                                                                                                                                                              | `descriptor/arguments.py:132`                                                                                         |
| D6  | Miniscript nesting is unbounded: depth 1000 raises `RecursionError`. MicroPython's stack is far smaller than CPython's.                                                                                                                        | `descriptor/miniscript.py`, `descriptor/descriptor.py`                                                                |
| D7  | Mutable default arguments are shared between instances. `InputScope().unknown is InputScope().unknown` is `True`. Mutating one leaks into the next and causes a "Duplicated key" error. 12 sites (ruff B006).                                  | `psbt.py`, `psbtview.py`, `transaction.py`, `script.py`, `liquid/pset.py`, `descriptor/arguments.py`                  |
| D8  | `address_to_scriptpubkey` returns `None` for a valid base58 address with an unknown prefix. It does not check the payload length: a 5-byte payload yields the malformed script `76a914<5 bytes>88ac`. A bare `except:` hides the base58 error. | `script.py:176-197`                                                                                                   |
| D9  | 7 bare `except:` clauses also catch `KeyboardInterrupt`/`SystemExit`. Narrow them (feature detection → `ImportError`/`Exception`).                                                                                                             | `base.py:67`, `hashes.py:11`, `script.py:186`, `util/__init__.py:5`, `util/secp256k1.py:10,74`, `liquid/pset.py:96`   |
| D10 | `util/key.py` `generate_privkey` uses `random` (S311). Find out whether any library path can reach it. If one can, switch to `misc` secure randomness. If none can, make that explicit.                                                        | `util/key.py:372-395`                                                                                                 |
| D11 | No BIP341 128-level depth limit was found in taptree parsing. Verify, then enforce.                                                                                                                                                            | `descriptor/taptree.py`                                                                                               |
| D12 | `HDKey` derivation past depth 255 fails only at serialization time. It should raise `HDError` at derivation. Verify first.                                                                                                                     | `bip32.py`                                                                                                            |

## 4. Target metrics (definition of done)

Each target must be reproducible with the stated command. Report baseline → final for each.

| ID  | Metric                                                 | Command                                                                                                                                                                                                                                                                                                                                                 | Target                                                                                                                                                                                                                                                                   |
| --- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| M1  | Tests pass on the minimum and maximum supported Python | `pytest` in venvs created **outside the repo** (e.g. `uv venv --python 3.10 <tmp>/py310`). Install as CI does: `pip install --require-hashes -r constraints-dev.txt && pip install --no-deps -e .`. If the hashed pins do not resolve on your OS, install `pytest pytest-cov` unpinned there and note it. Do not modify or recreate the repo's `.venv`. | 0 failures on 3.10 and 3.13. Existing tests kept.                                                                                                                                                                                                                        |
| M2  | Fuzz, CI run (deterministic seed, stdlib only)         | `pytest tests/tests/test_fuzz.py`                                                                                                                                                                                                                                                                                                                       | 0 unexpected exceptions. Runtime ≤ 60 s on the pure-Python backend.                                                                                                                                                                                                      |
| M3  | Fuzz, long run                                         | `EMBIT_FUZZ_ITERS=200000 pytest tests/tests/test_fuzz.py`                                                                                                                                                                                                                                                                                               | 0 unexpected exceptions. No single input slower than 1 s.                                                                                                                                                                                                                |
| M4  | Round-trip property for every fuzz input that parses   | part of `test_fuzz.py`                                                                                                                                                                                                                                                                                                                                  | `Transaction`, `Script`, `Witness`, `HDKey`: `serialize(parse(b)) == b`. `PSBT`/`PSET`: serialization is idempotent after one round trip.                                                                                                                                |
| M5  | Resource bounds                                        | `pytest tests/tests/test_parsing.py`                                                                                                                                                                                                                                                                                                                    | No `stream.read(n)` with `n > MAX_SIZE` (0x02000000, as in Core's `serialize.h`), checked with `SequentialStream.max_read`. Nesting depth 10,000 raises `DescriptorError`. A 1 MB string into base58, bech32, descriptor or mnemonic parsing returns or raises in < 1 s. |
| M6  | Ruff                                                   | `ruff check src`                                                                                                                                                                                                                                                                                                                                        | 0 errors with the current rule set (`E,F,B,S`). Re-enable ruff in CI. `per-file-ignores` allowed only for F403/F405 in the backend star-import modules, plus B905 globally (MicroPython has no `zip(strict=)`).                                                          |
| M7  | Black                                                  | `black --check src tests` (version pinned in `.pre-commit-config.yaml`)                                                                                                                                                                                                                                                                                 | 0 files. One formatting-only commit, with its hash added to `.git-blame-ignore-revs`. Add a CI step.                                                                                                                                                                     |
| M8  | Mypy                                                   | `mypy src`                                                                                                                                                                                                                                                                                                                                              | 0 errors outside `liquid/`. `liquid/` stays at or below 134, enforced by a per-module override. Add a CI step.                                                                                                                                                           |
| M9  | Coverage                                               | `pytest --cov=embit --cov-branch`                                                                                                                                                                                                                                                                                                                       | Pure-Python job: ≥ 85% total line coverage. Line coverage ≥ 95% for `compact`, `script`, `transaction`, `psbt`, `psbtview`, `bip32`, `ec`, `bech32`, `base58`, `bip39`. ≥ 85% for `descriptor/*`. Set `fail_under` in `pyproject.toml` to the achieved total minus 1.    |
| M10 | ctypes backend in CI                                   | new CI job builds the submodule per `secp256k1/README.md`, then runs `EMBIT_REQUIRE_BACKEND=1 pytest -rs`                                                                                                                                                                                                                                               | 0 failures and **0 skips**. Test helpers fail instead of skip when the env var is set. Coverage of `ctypes_secp256k1.py` ≥ 75% in that job.                                                                                                                              |
| M11 | MicroPython syntax                                     | `mpy-cross` (pinned current release) on every `src/embit/**/*.py`                                                                                                                                                                                                                                                                                       | 0 compile errors. Add a CI step. Record the baseline first.                                                                                                                                                                                                              |
| M12 | Official vectors pass on both backends                 | `pytest tests/tests/test_vectors_*.py`                                                                                                                                                                                                                                                                                                                  | 100% of the vectors listed in task T6.                                                                                                                                                                                                                                   |
| M13 | Packaging still passes                                 | `python -m build --sdist --wheel --no-isolation && python tools/verify_package_artifacts.py`                                                                                                                                                                                                                                                            | Passes. Test data is not in the wheel.                                                                                                                                                                                                                                   |

If a target proves unreachable without breaking a constraint, stop on that metric. Report the best achieved value, the blocker, and the evidence. Do not relax the constraint.

## 5. Error contract to implement and document

- Public parsers on untrusted input may raise only subclasses of `EmbitError` or `ValueError`. This covers `parse`, `read_from`, `from_string`, `from_base58`, `PSBTView.view`, its accessors, and `address_to_scriptpubkey`.
- `compact` errors become `ValueError`, which is consistent with `compact.to_bytes`. Update internal call sites that catch `RuntimeError`.
- Add module-level limits. Name them and document them in `docs/api`:
  - `MAX_SIZE = 0x02000000` for any length prefix. Check it **before** calling `stream.read`.
  - A miniscript/descriptor nesting limit. Suggested value: 100. Choose a value that real policies never reach and that MicroPython's stack handles, and justify it in the commit body.
  - The BIP341 taptree depth of 128.
- Add a short "Errors and limits" section to `docs/api/README.md`.

## 6. Tasks, in order

Leave the tree green with all tests passing after each task. Keep a checklist in your working notes, not in the repo.

- **T0. Baseline**
  - Create the branch.
  - Re-measure M1–M13 and record the numbers. Mine may drift, so use yours.
  - Install `mpy-cross` and record the M11 baseline.
- **T1. Formatting-only commit (M7)**
  - `black src tests` and nothing else.
  - Add `.git-blame-ignore-revs`.
- **T2. Fuzz harness, `tests/tests/test_fuzz.py`**
  - Stdlib `random` with a fixed seed. Iterations per target come from `EMBIT_FUZZ_ITERS`; pick a default that meets the M2 runtime.
  - Byte mutators: flip, delete, insert, splice, truncate. Also insert CompactSize edge values: `fd`, `fe`, `ff` prefixes, `0xffffffffffffffff`, and non-canonical forms.
  - String mutators: grammar tokens `( ) , / * ' h < ; > { } and_v( v:`, empty segments, very long inputs.
  - Seeds: existing fixtures, e.g. `PSBTS` in `test_psbtview.py`, plus the vectors from T6.
  - Targets:
    - Bitcoin: `PSBT.parse`/`from_string`, `PSBTView.view` plus iteration over all inputs and outputs, `Transaction.parse`, `TransactionInput`/`TransactionOutput.parse`, `Script.parse`, `Witness.parse`, `compact.from_bytes`.
    - Keys and encodings: `HDKey.from_string`/`parse`, `ec.PublicKey.parse`, `ec.Signature.parse`, `ec.SchnorrSig.parse`, `Descriptor.from_string`, `address_to_scriptpubkey`, `bech32.decode`, `base58.decode_check`, `bip39.mnemonic_to_bytes`, the SLIP39 `Share` mnemonic parser.
    - Liquid: `PSET.parse`, `PSETView.view`, `LTransaction.parse`.
  - Oracle: the error contract from section 5, the round trip from M4, and per-input time.
  - Each crash class you find becomes a **minimized** regression test in `test_parsing.py`, or in a new `test_regressions.py`, committed with its fix.
  - Develop the harness locally, but commit it only when it passes. Fixes come first.
- **T3. Fix D1–D12 and everything else the fuzzer finds.** Fix at the root cause. One defect per commit.
- **T4. Ruff to 0 (M6)**
  - Rename E741 variables.
  - Prefix unused loop variables with `_`.
  - Mutable defaults are handled by D7 (`None` sentinel).
  - Run `mpy-cross` on the result to confirm `raise ... from` compiles. If it does not, ignore B904 and say why.
  - Re-enable ruff in `ci.yml` and remove the TODO.
- **T5. Mypy to target (M8).** Prefer real fixes: `None` checks, narrowed types, consistent return types. Add the CI step.
- **T6. Official vectors (M12)**
  - Download from upstream at a pinned commit.
  - Store under `tests/tests/data/vectors/<source>/` with a `README.md` that records the URL, commit SHA and sha256 of each file. Tests must not need network.
  - Vector sets:
    - BIP32 test vectors 1–5. Vector 5 is the invalid-key set.
    - BIP340 `test-vectors.csv`: sign and verify, including the invalid cases.
    - BIP341 `wallet-test-vectors.json`: scriptPubKey construction and key-path sighash.
    - BIP173/BIP350: valid and invalid bech32/bech32m strings and addresses.
    - BIP174, BIP370 and BIP371: valid and invalid PSBTs.
    - BIP380–386: descriptor valid, invalid and checksum cases. These are extracted from the BIP text.
    - BIP39 English `vectors.json`.
    - SLIP39 `vectors.json`.
  - First check which of these already exist in `tests/tests/`, and do not duplicate them.
  - If a vector fails, investigate. A failure is either a real bug (fix it and add a CHANGELOG entry) or a documented, intentional deviation (skip with the reason in the test, and list it in the report).
- **T7. Backend CI job and differential tests (M10)**
  - Add a CI job that checks out submodules, builds as documented, and runs the suite with `EMBIT_REQUIRE_BACKEND=1`.
  - Add `test_backend_parity.py`. It imports `embit.util.ctypes_secp256k1` and `embit.util.py_secp256k1` directly (no env-var switch in library code) and checks over ~500 seeded cases:
    - identical pubkeys;
    - identical RFC6979 ECDSA signatures;
    - identical Schnorr signatures for the same aux;
    - identical ECDH output;
    - identical tweak results;
    - verify results that agree on valid and on mutated signatures.
  - Skip the module when the ctypes backend is unavailable, except under `EMBIT_REQUIRE_BACKEND=1`.
- **T8. Coverage (M9).** Fill gaps with behavior tests, invalid-input paths first. Enable `branch = true`. Set `fail_under`.
- **T9. MicroPython gate (M11).** Add the `mpy-cross` CI step. Pin the version and verify its hash: follow how `constraints-dev.txt` is maintained, or pin the hash in that step.
  - Optional stretch: run `tests/` under the MicroPython unix port. Report the result; it does not block.
- **T10. Docs and changelog**
  - "Errors and limits" section.
  - `CHANGELOG.md` `## [Unreleased]` entries under Fixed/Changed/Added.
- **T11. Final verification.** Run M1–M13 from a clean checkout of the branch (`git stash -u` / fresh clone) and record the output.

## 7. Do not change; record under "Decisions needed"

- **BIP39 NFKD normalization.** `bip39.mnemonic_to_seed` does not NFKD-normalize the mnemonic or the passphrase. BIP39 requires it, and MicroPython has no `unicodedata`. Normalizing now would change the seed for existing users with non-ASCII passphrases. Add a test that pins the current behavior. Write up the options in the report: CPython-only normalization, rejecting non-ASCII passphrases, or a documented limitation.
- **Submodule URL check.** `package-content-verification.yml` line 49 requires the submodule URL to be `ElementsProject/secp256k1-zkp`. `.gitmodules` points to a fork, so that job fails when it runs.
- **Future witness versions.** Should `address_to_scriptpubkey` accept witness versions 2–16 (BIP350-valid) or keep rejecting them?
- **Deviations from Core or a BIP.** Any other case where the stricter, correct behavior could reject inputs that users currently rely on.

## 8. Out of scope

- Constant-time behavior of the pure-Python secp256k1.
- Zeroizing secrets in memory.
- Performance work.
- Liquid feature work. Liquid is in scope only for parser robustness.
- Refactoring the PSBT signing and verification flow.
- Release, versioning, and changes to the publishing workflows.

## 9. Final report (your last message)

1. **Metrics table:** M1–M13 with baseline, final, target, the exact command, and met/not met.
2. **Commits:** `git log --oneline dev..HEAD`.
3. **Defects fixed:** ID → commit → regression test name. Include the new defects the fuzzer found.
4. **Exception-type and strictness changes** visible to callers, matching the CHANGELOG.
5. **Decisions needed:** section 7 items plus any you added, each with options and a recommendation.
6. **Not reached:** each missed target with the blocker and the evidence.
