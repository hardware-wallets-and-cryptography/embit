# embit hardening notes

## Intro

Everything needed to continue and finish the embit hardening task lives in this
folder; nothing outside the repository is needed. Start here.

**Only Python 3.10 and the custom MicroPython 1.12 build may run, for anything
([Interpreters](#interpreters)).**

- [`HARDENING_PROMPT_CONTINUE`](HARDENING_PROMPT_CONTINUE.md): the task. The original prompt
  plus per-item status (`↳` lines) with commit evidence.
  [`HARDENING_PROMPT_INITIAL`](HARDENING_PROMPT_INITIAL.md) is the original prompt
  without status.
- This file: next steps, decisions, tools, environment and working conventions
  (the "continuation notes").
- [`mpy-cross.md`](mpy-cross.md): how to run the M11 MicroPython syntax check
  (with MicroPython 1.12's `mpy-cross`, the one f469-disco uses).
- [`gate.sh`](gate.sh): the pre-commit gate.
- [`tools/`](tools): fuzz drivers and differential-check tools.
- [`scratch/`](scratch): one-off check scripts,
  [`scratch/mpshim/`](scratch/mpshim) (MicroPython shim for the pure-Python backend),
  [`scratch/s8/`](scratch/s8) (S8: `build_mp112.sh` and `patches/` build the
  MicroPython 1.12 f469-disco runs; `mp_suite.py` runs the tests; `mpy_check.sh`
  is the mpy-cross syntax check; `mp_depth_ops.py`, `mp_depthscan.sh` and
  `mp_maxdepth.py` probe the stack, `mp_multi_a.py` the heap, `mp_megabytes.py`
  the timing; `mp_facts.py` compares MicroPython 1.12 behaviours across the
  builds), `scratch/andor_eval.py` and `scratch/bip379eval.py` (S11's
  miniscript checks, Tools).
- [`sources/`](sources): pinned copies of every upstream file the commits cite
  (Bitcoin Core, Elements, BIPs, SLIP-0039, Trezor vectors), with sha256 sums.
  [`check_sources_and_vectors.sh`](check_sources_and_vectors.sh) checks them and
  `tests/tests/data/vectors` against their sums and upstream (`--offline` skips
  the download).
- [`dep_bitcoind.md`](dep_bitcoind.md) and [`dep_elementsd.md`](dep_elementsd.md):
  the regtest nodes of `tests/integration` (not in CI), built or downloaded into
  `embit-hardening/bitcoind` and `embit-hardening/elements` by
  `dep_build_bitcoind.sh` and `dep_install_elementsd.sh`.
- `git_find_shas_in_messages.sh` and `git_fixin.sh`: the user's history helpers.
  `git_fixin.sh` rebases and offers to force-push; run it only when the user asks.

The folder is committed on the hardening branch: the task file and the notes
are versioned with the work they describe. It isn't packaged (`MANIFEST.in`
doesn't include it), and CI's checks cover `src` and `tests` only.

## Interpreters

Rule, with no exception: "Only Python 3.10 and the custom MicroPython 1.12 build are allowed".

- **CPython: Python 3.10 only** (3.10.22, from uv). Two venvs qualify, the repository's `.venv` and `hardening-notes/embit-hardening/py310` (Environment). Run them by path, `.venv/bin/python` or `hardening-notes/embit-hardening/py310/bin/python`, never as a bare `python` or `python3`: on this Mac `python3` is Homebrew's 3.15 and there is no `python`. Give uv `--python 3.10` every time. The rule covers everything that runs Python: pytest, black, ruff, mypy, build, pre-commit and its hook environments, the tools and scratch scripts, MicroPython's build (`build_mp112.sh` passes `PYTHON=` the `py310` interpreter to make) and containers.

- **MicroPython: the custom build only**, MicroPython 1.12 as `scratch/s8/build_mp112.sh` builds it from f469-disco's pins (`hardware-wallets-and-cryptography/micropython@6bdf1b6`) into `hardening-notes/embit-hardening/mp112/bin`. `micropython`, f469-disco's unix build with its `secp256k1`, `hashlib` and `hmac` usermods, runs every MicroPython test and probe; `micropython-32k` the stack checks; `mpy-cross` M11. The `-stock` builds of the same checkout only run the pure-Python backend with the shim (S8).
- **Not allowed:** any other CPython (3.11 to 3.15, Homebrew's, macOS's, a container's own), MicroPython v1.29.0 or any other MicroPython, and `mpy-cross` from PyPI. Where this folder mentions them, it records sessions 1 to 8: don't repeat those runs.
- **Commits:** the black hook's environment in the shared pre-commit cache (`~/.cache/pre-commit`) was built with Homebrew's Python 3.15. Commit with `PRE_COMMIT_HOME=$PWD/hardening-notes/embit-hardening/pre-commit git commit ...`: pre-commit then builds and uses its own environment there with `.venv`'s Python 3.10 (for `language_version: python3` it takes the interpreter that runs it), and the gate checks that environment.
- If an allowed interpreter is missing or reports another version, stop and tell the user; never substitute another.
- S9 deleted the leftovers of forbidden interpreters (Environment). The rule lives in these notes; the user declined a Copilot Memory entry for it.

## Next steps

The hardening task is done at `8c1cd43` (S13): T8 to T11 are finished and the final report was given (S13's last message; `HARDENING_PROMPT_CONTINUE.md` section 9 maps its items). Code commits: `git log --oneline f469-disco--pin..HEAD -- . ':!hardening-notes'`, 119 at `8c1cd43`; two of them cancel out, `ea06ea9` (a notes commit that also deleted `SECURITY.md`) and `8c1cd43` (restores it). The gate is green there (334 passed, 100 skipped, 28,396 subtests on py310; MicroPython 1.12, 277 tests, OK; about 80 s). T11's results are in the ↳ column of M1–M13 in `HARDENING_PROMPT_CONTINUE.md`.

1. **The open decisions** ("Decisions needed", one table with a recommendation each): the user picks; each change gets its own commit under the usual rules (one defect per commit, regression test, CHANGELOG, citation, gate, ask after the commit). #1 (BIP39 NFKD) is decided (S13) but not implemented: implement it when the user asks.
2. **Housekeeping, deferred by the user (S13):**
   - remove the T11 worktree and its venv: `git worktree remove hardening-notes/embit-hardening/t11`, then delete `hardening-notes/embit-hardening/t11venv`;
   - optionally point the `tests/tests/test_fuzz.py` docstring to "Errors and limits" in `docs/api/README.md` (a `tests:` commit);
   - strip this folder from the branch that goes upstream (user, S13: it stays out of upstream).
3. **Coverage, if it is taken up again.** M9's target is 83% total line coverage since S13 (user), met at 83.73% (5471/6534; 82.54% with branches, which `fail_under = 81` gates). The original 85% is 83 lines away, 20% of the 425 uncovered lines outside `ctypes_secp256k1.py`. Largest gaps: `util/key.py` 112 missing (72.41%), `util/py_secp256k1.py` 86 (67.91%), `miniscript` 54, `psbt` 29, `wordlists/base.py` 25, `descriptor/arguments.py` 23, `util/secp256k1.py` 18, `slip39` 14. Tips:
   - How to measure a module: `mkdir -p hardening-notes/embit-hardening/s13 && COVERAGE_FILE=hardening-notes/embit-hardening/s13/.cov hardening-notes/embit-hardening/py310/bin/python -m pytest -q -p no:cacheprovider --cov=embit --cov-branch --cov-report=json:hardening-notes/embit-hardening/s13/cov.json` (about 80 s), then `.venv/bin/python hardening-notes/scratch/missing.py hardening-notes/embit-hardening/s13/cov.json util/key.py` (missing lines and branches, grouped by function).
   - Start with the pure-Python backend: 38 of the 86 missing lines of `util/py_secp256k1.py` and 21 of the 112 of `util/key.py` are `raise` lines of input checks, each with an uncovered branch. `test_backend_parity::test_argument_lengths` and `test_refused_values` (`4ff650a`) reach them only with the library, since that module is skipped without it. A pure-Python twin that runs the same argument table against `py_secp256k1` alone (e.g. in `test_regressions`, or a module that isn't skipped) should cover most of the 83 lines by itself. Keep the tables shared, not copied, and check behavior (ValueError, round trips), not typed values (constraint 8).
   - Then the point arithmetic of `util/key.py` (`double()`, `add()`, `add_mixed()` with infinity and equal points, `lift_x()` for non-residues, `get_bytes()`/`set()` of uncompressed keys): compare with `ec` and the BIP340/BIP341 vectors, which already check those paths indirectly. Some `modsqrt()`/`jacobi_symbol()` branches serve only primes secp256k1 doesn't use (p ≡ 3 mod 4); report them as unreachable rather than test them.
   - `wordlists/base.py`, `descriptor/arguments.py` and `slip39` are small, independent gaps (invalid input first). `miniscript`'s remaining 54 are spread over `verify()` and `properties()` branches that BIP379's vectors don't reach; check whether each is reachable before testing it.
   - MicroPython doesn't run the pure-Python backend (it has its C `secp256k1`), so these tests are CPython-only, like `test_backend_parity`.
   - Left uncovered on purpose, unreachable (S10, S11): in psbt the `PSBTScope` base methods, `parse_unknowns()` for 0x04/0x05, the empty-key returns; in psbtview "Global version must be 4 bytes", "Missing something important in PSBT", the constructor's missing-transaction check, "Inputs were not verified", "Invalid sighash"; in descriptor the `script_pubkey()` of bare miniscript and the keys of a tree without an internal key (only the constructor builds them).

## Decisions made (justify in the report)

### Session 1 (S1):

- ✅ Miniscript depth 16; MicroPython measurements are in the `8464a4b` body.
- ✅ Taptree depth 128 (consensus).
- ✅ A base58 cap of 1000 characters.
- ✅ Miniscript numbers ≤ 2^31−1.
- ✅ PSET outputs may omit amount and script.
- ✅ A SLIP39 group index ≥ the group count is accepted, as in the reference implementation.
- ✅ Uppercase bech32 is accepted (BIP173).

### Session 2 (S2):

- ✅ `multi`/`multi_a` limits apply while parsing.
- ✅ Taproot leaves get the `wsh()` type checks.
- ✅ BIP389 lengths are checked in `tr()` only.
- ✅ PSBTv2 counts above `MAX_SIZE` raise.
- ✅ Fixed paths apply only to non-ranged descriptors.
- ✅ Derivation indexes must be ASCII digits.
- ✅ Uncompressed keys are rejected only in segwit contexts.
- ✅ The script size check measures the compiled script.
- ✅ `PSBT` reads the global transaction without witnesses; `PSET` keeps `LTransaction`.

### Session 3 (S3):

- ❌ The control block upper bound (m ≤ 128) is enforced at PSBT parse time per BIP341 and consensus (`TAPROOT_CONTROL_MAX_SIZE`), although Core's PSBT parser checks only the 33 + 32m shape.
- ✅ User: no `tr()` cap.
- ✅ BIP370 required locktimes stay in `unknown` after validation, so serialization is unchanged.
- ✅ Both BIP341 SigMsg mistakes are fixed in one commit, because vector 131 (SINGLE|ACP) needs both.
- ✅ Legacy `SIGHASH_SINGLE` without an output is deliberately _not_ aligned with Core.
- ✅ Core's `tx_valid.json` became a vector source although T6 doesn't list it. Core's `sighash.json` can't be used (random 32-bit hash types).

### Session 4 (S4):

- ✅ User: descriptor checksums are enforced by default (`2155890`), checked only when a `#` is present, before parsing.
- ✅ `address_to_scriptpubkey()` accepts only the bech32 HRPs of `embit.networks.NETWORKS`; Liquid addresses go through `embit.liquid.addresses.addr_decode()`.
- ✅ Test-only commits use the `tests:` prefix and no CHANGELOG entry.
- ✅ `test_slip39.py`, `test_bip32.py` and `test_bip39.py` keep their copied vectors because MicroPython runs them; BIP32 and BIP39 files are not stored.
- ✅ Vector tests check every vector of each stored file; BIP341 control blocks are not tested; descriptor vectors use a conditional strict skip.
- The PSBT unchecked path signing P2PKH from a witness UTXO was recorded as a decision rather than changed.

### Session 5 (S5):

- ✅ M5 (`0929429`): a running lower bound on the script size, counted per fragment and wrapper (`OPS_SIZE`, `NEXT_OPS_SIZE`) and per argument (`len(arg)`), shared through a private `_ScriptSize` passed as the new optional `size=` keyword. It leaves out what isn't known while parsing (OP_VERIFY from `v:`, a second byte of n in `multi()`, uncompressed keys), so it never rejects a script that fits; the exact check on the compiled script runs after the type checks (`Descriptor.__init__` as before; `TapLeaf.read_from()` for leaves). Compiling before `verify()` raised `IndexError` for `multi_a(1)` (the first version of the change did; `test_taproot_leaves_are_type_checked` caught it). `sh()` gets its 520-byte bound while parsing too. Bare `Miniscript.read_from()` stays unlimited. The Tapscript limit applies on the parse path only.
- ✅ Group B (`c7ce9fb`) also covers the compressed `PSBT_IN_NON_WITNESS_UTXO`, which kept the last copy; the fields compressed parsing drops are not checked (documented).
- ✅ Group C (`d563ad8`): both derivation length errors say "Invalid derivation path length".
- ✅ Group D (`e4a93b9`): a port of Core's `IsValidSignatureEncoding()` and `IsDefinedHashtypeSignature()` instead of `ec.Signature.parse()`, so high S parses on both backends, as in Core's PSBT parser (no LOW_S flag). Verified against a literal translation on 336,580 inputs.
- ✅ Defects the harness found while T2 was prepared got their own fix commits first (`7055c4b`, `22b6cea`); the harness commit comes after.
- ✅ `7055c4b` is under Changed (stricter parsing of malformed input), `22b6cea` under Fixed (round-trip class, like S1's Liquid entry). `22b6cea` fixes Bitcoin and Liquid together (same rule, Core and Elements cited), like `8e4279a`.
- ✅ Messages for the new checks follow the existing "Invalid … key" and "Duplicated …" patterns; `22b6cea` uses Core's own "Superfluous witness record".

### Session 6 (S6):

- ✅ User: no `Co-authored-by` trailer; the Liquid re-exports (option 1 of 4, redundant aliases; Specter DIY imports `ser_string` from `embit.liquid.psetview`); stop before T5 part H; every script used for checks lives in this folder.
- ✅ Lint and typing commits change no behaviour and get no test and no CHANGELOG entry, like T1's black commit; each body names its differential check. A namespace change callers can see (the Liquid modules) gets a Changed entry.
- ✅ Re-exports are marked with redundant aliases (`X as X`), as `misc.py` already did for `urandom`, not with `__all__`, which would change what `import *` gives.
- ✅ `raise ... from None` inside `except` blocks in `src`: MicroPython v1.29 prints "Warning: exception chaining not supported" for any other cause where `MICROPY_WARNINGS` is on (`py/vm.c`, `MP_BC_RAISE_FROM`). S1's `from e` in `psbt.py` (`edba155`) changed too. S8: MicroPython 1.12, which f469-disco runs, prints it for `from None` too; its STM32F469DISC board has no `MICROPY_WARNINGS` and prints neither (`fbaadf5` says so).
- ✅ B905 is ignored project-wide (MicroPython's `zip()` takes no keyword arguments, checked on the unix port, v1.29.0 and, in S8, 1.12); the backend's F403 moved from an inline file-level `noqa` to `per-file-ignores`, with its reason.
- ✅ `embit.misc` tests `if not TYPE_CHECKING and sys.implementation.name == "micropython":` with `TYPE_CHECKING = False` defined there: no `typing` import, and mypy checks the CPython branch. The operand order matters (mypy's reachability evaluates `and` from the left). The Liquid modules keep their own MicroPython test; part H's override covers them.
- ✅ Untyped values a function returns go through typed locals (`res = stream.write(...)  # type: int`), not through parameter annotations or casts: no signature changes. Variables are typed with `# type:` comments, never annotations: f469-disco freezes embit with the mpy-cross of MicroPython 1.12, which can't parse `x: T = v`, `self.x: T = v` or `NAME: T`.
- ✅ `HDKey.key` is `ec.PrivateKey | ec.PublicKey`, narrowed with `isinstance` (section 7 item).
- ✅ Defects found by the type review got their own fix commits before the typing commit of the same file (`da282f3`, `8119cfa`, `bc43fac`). The output index check raises `PSBTError` in the accessors and leaves parsing as it is; Core's rejection while parsing is a section 7 decision.
- `_output_total` starts at 0 (`_output_digests` marks the output pass as done), and `_verify_inputs()` refuses missing facts instead of iterating over a default (fail closed).

### Session 7 (S7):

- User: the blind sum's argument checks and every defect of the backend comparison fixed, each in its own commit; `# type: ignore[attr-defined]` for `secp256k1.ctx` (option 1 of 3) and `# type: ignore[override]` for `KeyHash.parse_key()`; M10 in two CI steps (the backend job's main step deselects the vector tests, which get their own step); stop before T8.
- A defect the type review or the comparison finds gets its own commit before the typing, test or CI commit of the same area, as in S6; defects found while preparing a commit (recovery id output, normalize argtypes, negation) were reported after their commits.
- The backend comparison passes only structures a backend made: libsecp256k1 doesn't check hand-made ones (an all-zero public key aborts). Mutated signatures are judged by parsing and verifying together, which covers the documented DER difference (high S, out-of-range numbers).
- Liquid findings of S7 (field sizes, negation results) are recorded for decision, not changed: Liquid is in scope for parser robustness, and these touch Elements field rules and Liquid feature code.
- ✅ Tests of the active backend's behavior go in `test_regressions` (gate on pure Python, the backend job on libsecp256k1, MicroPython); tests that need both backends by name, or whose result on MicroPython's C module is unknown (negation, recovery ids), go in `test_bindings` (CPython only, skipped without the library).
- ✅ New `ValueError` messages repeat the ctypes binding's ("Failed to tweak the secret", "Failed parsing compact signature"), so both backends raise the same text.
- CHANGELOG: aborts, crashes, over-reads and wrong results under Fixed; `IndexError` → `ValueError` and newly refused input under Changed, as for S1's `ec.Signature.parse()` entry.
- ✅ The MicroPython shim is generated from `src` (`scratch/make_mpshim.py`); the S5 copy had missed `7055c4b`.
- ✅ Typing commits: `tools/astsame.py --annotations` (the AST without annotations is unchanged) plus MicroPython runs of the changed code.
- ✅ The CI backend job uses Python 3.13 (S9: 3.10 since `9932b0e`, the user's interpreter rule), runs both test steps with `-q -rs` (pytest 9.0.3 shows subtests and their skips only with `-q`), installs the library as `secp256k1/README.md` says, and gates the ctypes module's line coverage at 75%; the package job waits for it.

### Session 8 (S8):

- User: the type-comment fix folded into the typing commits it belongs to; every MicroPython claim in the commit bodies re-checked on 1.12; the tests MicroPython runs fixed for 1.12, each fix folded into the commit that added the test (option 1 of 3); no `Co-authored-by` trailer on any commit (S8 removed 55); the S8 harness kept in this folder (`scratch/s8/`). History was rewritten for this.
- ✅ MicroPython 1.12 (f469-disco's micropython pin `6bdf1b6`) is the reference for M11 and for every MicroPython check; v1.29.0 results in older notes and `↳` lines are history. The runtime is f469-disco's unix build with its `secp256k1`, `hashlib` and `hmac` usermods (`scratch/s8/build_mp112.sh`); the stock 1.12 port, with the pure-Python shim, only for the pure-Python backend's tests.
- ✅ Device stack: the 32 KB build stands for STM32F469's 16 KB on 32 bits, as in S1. At `MAX_MINISCRIPT_DEPTH` two walks overflowed it on 1.12, `len()` of an `and_v` chain and `compile()` of a wrapper chain; `8464a4b` now takes a frame less per level in both (`len_args()` loops, wrappers call `self.arg.compile()`), with the same compiled scripts.
- ✅ Tests that MicroPython runs: sizes shrink under `MICROPYTHON` (`test_parsing.py`) or `sys.implementation.name` (50 KB strings, 1,000 levels, a 16-level tree), and cases that can't fit its 2 MB heap with the tests loaded are CPython only (999-key `multi_a()`, scripts at the P2WSH and Tapscript limits); the CPython cases are unchanged. Helpers read positions with `seek(0, 1)` and ask `BytesIO` for no more than it holds; the pubkey test's curve points are constants.
- ✅ `hashes.py`'s comment: stock MicroPython has no `hashlib.new()`; f469-disco's has one, so the firmware takes the C ripemd160.

### Session 9 (S9):

- ❌ T8 tests check behavior against independent data or properties, never a vector typed in (constraint 8): WIFs against the payload `base58.decode_check()` returns, builders against Core's `tx_valid.json`. A `TypeError` for a text stream is pinned on purpose: it is the caller's mistake, not malformed input.
- ✅ User: only Python 3.10 and the custom MicroPython 1.12 build may run (Interpreters), in the notes, the gate, the scripts and CI, except CI's `tests` matrix, which keeps 3.10 to 3.13; the leftovers of other interpreters deleted; the `-stock` 1.12 builds allowed; the `Witness.__hash__` fix next, in its own commit (Next steps); stop after `683ea1a`.
- ✅ The gate checks the interpreters before anything else and refuses to run otherwise: `py310` and `.venv` report 3.10, so do the pre-commit environments under `embit-hardening/pre-commit`, `micropython` imports f469-disco's `secp256k1` and reports 1.12, `mpy-cross` emits mpy v5. On 3.10, black warns once per run that it can't parse code formatted for 3.14 (`requires-python` makes py314 a target); CI's lint job, also on 3.10, gets it too.
- ✅ Commits use a pre-commit cache of their own (`PRE_COMMIT_HOME`): the shared one's black environment was built with Homebrew's 3.15, and pre-commit only builds a new one, with the interpreter that runs it, where none exists.
- ✅ MicroPython's build gets `PYTHON=` a 3.10 interpreter locally (`build_mp112.sh`) and in CI (`9932b0e`); a clean rebuild with fake `python` and `python3` first on `PATH` never called them.
- ✅ `a86608c`: unknown WIF prefixes are refused after the length and compression flag checks, so the inputs those refuse keep their messages; "Wrong WIF prefix" follows the existing "Wrong WIF …" messages. CHANGELOG under Fixed: the parsed key didn't round trip (`wif()` raised `TypeError`). Bitcoin Core accepts only its own chain's prefix; embit keeps any prefix of `embit.networks.NETWORKS` (0x80, 0xef; Liquid's are the same).

### Session 10 (S10):

- ✅ `670986e`: `Witness` drops its `__hash__` override and hashes its serialization (`EmbitBase.__hash__`). The body cites Python 3.10's data model ("The only required property is that objects which compare equal have the same hash value;").
- ✅ User: two `sign_with()` defects found while writing the psbt tests, each fixed in one commit for both `PSBT` and `PSBTView` (option "Fix both, one commit"):
  - `80ce7de`: an extended private descriptor `Key` passed as `root` raised `AttributeError` (no `sign()`) on an input paying to its own key; it now signs with `root.private_key`. Body cites BIP174's Signer (bitcoin/bips@9f3d3bc6).
  - `6b44181`: when the root's key is also in the input's derivations (an `HDKey` with an empty path, a descriptor key with an origin), the returned count counted one signature twice. A `root_signed` flag skips that derivation. No BIP text applies; the body cites the docstring "Returns number of signatures added to PSBT."
  - Both: the PSBT and PSBTView differentials (`utxo_eval.py`, `utxo_view_eval.py`) gave 0 differences over 6,186 PSBTs; libsecp256k1 suite passed.
- ✅ Coverage tests that leave lines uncovered say why in the notes, not in the code: the remaining lines of `ec`, `script` and `bip32` are unreachable (Next steps; M9).
- ✅ User: commit message drafts are written with perl (`perl -e 'open(my $f, ">", "/tmp/X.msg") or die; print $f q{...}'`), then `git add` and `git commit -F` in separate calls; a heredoc into a file was denied by permissions.
- The psbt tests were saved as `scratch/s10/psbt_tests.patch` at the stop instead of committed; S11 committed them (`3b8bf17`) and removed the patch.

### Session 12 (S12):

- ✅ User: the 85% total is reported as not reached, with tips for a later attempt (Next steps, T8 1.).
- ✅ User: the backend gate under `branch = true` is kept at 75% by testing the Bitcoin bindings' bad-input paths (option A, over lowering it to 71% or measuring lines only); `4ff650a`.
- ✅ User option "Two commits": the probe for those tests found three defects in signing extra data, all reachable only through `embit.util.secp256k1` directly (`ec.PrivateKey.sign()` and `schnorr_sign()` pass `None` or 32 bytes):
  - `4bbf777`: the ctypes `ecdsa_sign()` let `b""` through (`if extra_data and ...`), and `schnorrsig_sign()` didn't check the auxiliary data's length, so libsecp256k1 read 32 bytes past a shorter buffer, or ignored bytes after the 32nd. Cites the libsecp256k1 headers in the submodule (`secp256k1.h` RFC6979, `secp256k1_schnorrsig.h` `ndata`); Fixed.
  - `6b86fac`: the pure-Python `ecdsa_sign()` took extra data of any length, where ctypes and f469-disco's MicroPython module ("Data should be 32 bytes long", checked on the 1.12 unix build) raise `ValueError`. Fixed.
  - Both raise `ValueError` for extra data that isn't `None` or 32 bytes, `b""` included; `None` and 32 bytes give the same signatures as before (backend parity tests unchanged).
- The other 24 shared bindings already agreed: every wrong length raises `ValueError` on both backends (`embit-hardening/s12/probe_lengths.py`, `probe_refuse.py`, not committed).

### Session 11 (S11):

- ✅ User: four defects found while writing coverage tests, each fixed first in its own commit:
  - `e814eef`: `InputScope.update()` and `OutputScope.update()` replaced `taproot_internal_key` even with `None`, so `PSBTView.write_to()` with `extra_input_streams` (a `sign_with()` signature stream) dropped `PSBT_IN_TAP_INTERNAL_KEY`, and `extra_output_streams` `PSBT_OUT_TAP_INTERNAL_KEY`. User option "Fix both, one commit": the other scope's key wins only when it has one, as for `value` and `sighash_type`; Core keeps the existing key (`psbt.cpp` `Merge`), BIP174 lets the Combiner pick. Fixed (CHANGELOG), cites Core and BIP174's Combiner.
  - `9ad5fc1`: `DescriptorBase.serialize()`/`to_string()` went through a `write_to()` no descriptor class has, so `==`, `hash()`, `serialize()` raised `NotImplementedError` for `Descriptor`, `Miniscript`, `TapTree`, `Number` (and `to_string()` for the last three; `TapLeaf.to_string()` raised `UnicodeDecodeError`). Present since `master`. User option "Fix in DescriptorBase": `to_string()` returns `str(self)`, `serialize()` its ASCII bytes; `Key` and `TapLeaf` keep their binary `serialize()`. All 51 subclasses define `__str__` or `to_string()` below `DescriptorBase` (`embit-hardening/s11/check_str_recursion.py`, not committed). Fixed; cites the class docstring (no Core or BIP text applies).
  - `4306778`: `andor(X,Y,Z)` and `and_n(X,Y)` raised only when X was neither d nor u (`and` instead of `or`); BIP379 requires Bdu. Malformed input, fixed without asking first; Changed.
  - `3ab5e87`: `MultiA` inherited `Multi`'s `PROPS = "ndu"`; BIP379 gives `multi_a` only d, u, so `j:multi_a(...)` leaves passed. Found by BIP379's vectors (1,470 Tapscript rows); Changed.
- ✅ User: BIP379's miniscript vectors are stored and tested (`55141f5`, option "Store BIP379 vectors"): `valid_from_alloy.txt`, `invalid.txt`, `edge_cases.txt`, `scripts_from_rust[_tap].tsv` (8.4 MB) under `tests/tests/data/vectors/bitcoin-bips/bip-0379/`, `test_vectors_miniscript.py` (CPython only, 4 tests, 27,908 subtests, about 22 s on pure Python, 4 s on libsecp256k1). Like Core's `tx_valid.json` (S3), not a T6 set. Only z, o, n, d, u are compared (embit has no m, s, f, e). `malleable_from_alloy.txt`, `conflict_from_alloy.txt`, `opcodes.txt`, `props_from_rust[_tap].tsv`, `limits[_tap].txt` and `redeem.json` are not stored (sanity, resource counts and satisfaction, which embit doesn't implement). BIP379's text and the five files are in `sources/` (49 files); the fuzz harness doesn't seed from them.
- Coverage tests compare PSBTView's sighashes with `Transaction`'s (checked by Core's `tx_valid.json` and BIP341's vectors) and PSBTView's signatures with PSBT's: a property against an independently checked implementation, not a typed vector (constraint 8).
- The `is_*` properties of `Descriptor` (`is_wrapped`, `is_segwit`, ...) return truthy objects, not `bool`; the tests compare `bool()` of them. Not a defect; not changed.

### Session 13 (S13):

- ✅ User: `branch = true` and `fail_under = 81` (the total with branches, 82.54%, minus 1, rounded down to leave room for CI's 3.11–3.13), with `--no-cov` added to the two documented subset commands (`86750cb`). pytest-cov applies `fail_under` to every run, so M2, M5 and M12 run with `--no-cov`.
- ✅ User: the backend job's ctypes gate raised from 75% to 81% (`51ca0a1`; 81.42% with branches). On Linux the loader's first system query misses and the second loads the library, one more line and branch than on macOS, so CI's figure isn't lower; coverage rounds to whole percents, so the gate fails below 80.5%. actionlint 1.7.12 passes.
- ✅ T10: "Errors and limits" in `docs/api/README.md` (`660b50b`; docs only, no CHANGELOG entry). Every value and error type checked against `src`; the key, signature and extended key rules run on both backends (the pure-Python `Signature.parse()` refuses a high S with `ValueError`; libsecp256k1 parses it and `verify()` returns False).
- ✅ User: M9's target lowered from 85% to 83% total line coverage, met at 83.73%. It is the task's target, not a threshold in code; `fail_under` is unchanged.
- ✅ User: `SECURITY.md`, which notes commit `ea06ea9` deleted without saying so, restored unchanged (`8c1cd43`; its blob equals `master`'s).
- ✅ User: this folder stays out of upstream; strip it when publishing (T11).
- ✅ User: BIP39 NFKD (Decisions needed #1): document it as a limitation and add CPython-only normalization behind an opt-in. Not implemented yet.
- ✅ User: every open decision in one table with a Recommendation column (Decisions needed); the S11 item that combined three was split.
- ✅ User: housekeeping deferred (Next steps 2).
- T11 ran M1–M13 in a fresh worktree of `660b50b` (`embit-hardening/t11`) with its own venv (`embit-hardening/t11venv`: `constraints-dev.txt` with hashes, then `-e` of the worktree); M3 took 460 s at 200,000 mutants per target. The `head` worktree is removed.

## Decisions needed (report; ask the user when one blocks work)

Every open item, with its options and a recommendation. Details, citations and pins: `HARDENING_PROMPT_CONTINUE.md` section 7. Decided items are under "Decisions made".

| #   | Decision                                                                                                                                         | Origin            | Options                                                                    | Recommendation                                                                                                                                    | Status                         |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| 1   | BIP39 NFKD: `mnemonic_to_seed()` doesn't normalize the mnemonic or passphrase (MicroPython has no `unicodedata`); pinned by `9046c4f`              | §7                | CPython-only normalization; reject non-ASCII passphrases; document it      | Document it as a limitation, and add CPython-only normalization behind an opt-in (a new optional keyword; the default keeps today's seeds)        | ✅ decided (S13), not done     |
| 2   | `package-content-verification.yml:49` requires the submodule URL `ElementsProject/secp256k1-zkp`; `.gitmodules` points to a fork, so the job fails | §7                | Submodule back to upstream; the check accepts the fork; leave it           | Before publishing, point the submodule back at upstream if `d9560e0` is there, else let the check accept the fork; don't ship a failing job       | open                           |
| 3   | Witness versions 2–16 (and Core's P2A) rejected by `address_to_scriptpubkey()`; BIP350 vectors are strict skips                                 | §7                | Accept them (BIP350); keep rejecting                                       | Keep rejecting on a signer until a soft fork defines a version; revisit then                                                                      | open                           |
| 4   | Uppercase `H` accepted as a hardened marker (`aaa2ac7`); BIP380 lists it as invalid                                                              | §7                | Reject (BIP380); keep accepting                                            | Keep accepting: existing descriptors may use it, and it is unambiguous                                                                            | open                           |
| 5   | `sh()`/`wsh()` reject a plain key next to a multipath key, which BIP389 allows                                                                   | §7                | Allow (BIP389); keep rejecting                                             | Allow it, in its own commit with BIP389's valid vector                                                                                            | open                           |
| 6   | No miniscript sanity checks (Core's `IsSane()`: non-malleability, timelock mixing, duplicate keys, op and stack limits)                           | §7                | Implement them; document their absence                                     | Documented since `660b50b`; implement non-malleability and timelock mixing first, as a follow-up                                                  | open                           |
| 7   | A ranged descriptor's `script_pubkey()` compiles its keys as written (a template, not an address)                                                | §7                | Raise for ranged descriptors; keep                                         | Keep (tests rely on it); document it                                                                                                              | open                           |
| 8   | `2f72e11` changed the address of non-ranged descriptors with a fixed path after an xpub (the old one was wrong)                                  | §7                | Keep, with a release note; revert                                          | Keep the fix; call it out in the release notes                                                                                                    | open                           |
| 9   | Unsupported BIP380–390 forms (`REJECTED` in `test_vectors_descriptor.py`: top-level `pk()`/`multi()`, `combo()`, `raw()`, `addr()`, `rawtr()`, `musig()`, `*h`, ...) | §7 | Implement; keep rejecting                                                  | Keep rejecting (feature work, out of scope); list them in the docs                                                                                | open                           |
| 10  | `MAX_MINISCRIPT_DEPTH = 16` rejects deeper miniscript that parsed on CPython                                                                     | §7, S1            | Keep 16; raise it                                                          | Keep 16: real policies stay below 10, and every operation fits MicroPython's stack at 16 (`8464a4b`)                                              | open                           |
| 11  | Taptree depth 128 (consensus) is beyond MicroPython 1.12's stack: a tree fails from 30 levels when parsed, 20 in `str()` (32 KB)                 | §7, S8            | Lower limit on MicroPython; iterative tree walks; document                 | Document it now; make the tree walks iterative later (keeps the consensus limit everywhere)                                                       | open                           |
| 12  | `multi_a()` with a few hundred keys doesn't fit MicroPython 1.12's 2 MB heap (fails from about 290; at `master` from about 200 in `str()`)        | §7, S8            | Lower `MultiA.MAX_KEYS` on MicroPython; document                           | Document it: it fails with `MemoryError`, never with a wrong result                                                                               | open                           |
| 13  | The Tapscript size limit applies when a leaf is parsed, not to a `TapLeaf` built in code                                                         | §7, S5            | Keep; check built leaves too                                               | Keep it (built leaves may hold keys that aren't Taproot keys yet)                                                                                 | open                           |
| 14  | Legacy `SIGHASH_SINGLE` without an output: embit returns `00…01`, Core signs `uint256::ONE`                                                      | §7, S3            | Raise `TransactionError`; keep (signatures invalid, harmless)              | Raise `TransactionError`; never match Core (a signature over a constant fits any spend of that key)                                               | open                           |
| 15  | PSBTv2 nLockTime ignores BIP370's `PSBT_IN_REQUIRED_*_LOCKTIME` (8 strict skips); fails safe, documented in `docs/api/psbt.md`                   | §7, S3            | Implement BIP370's lock time rule; keep documented                         | Implement it in a reviewed follow-up (it changes signing, out of scope here); keep it documented until then                                       | open                           |
| 16  | With `verify_utxos=False`, `sign_with()` (and `PSBTView.sign_with()`) signs a P2PKH input whose only UTXO is a `witness_utxo` (BIP174 forbids)   | §7, S4            | Refuse on the unchecked path too; keep the opt-out                         | Refuse it: it changes only the explicit opt-out, whose script checks already refuse                                                               | open                           |
| 17  | `schnorr_sign()` without aux skips BIP340's aux masking (both backends)                                                                          | §7, S4            | Align with BIP340 (signatures change); document                            | Document it; align only in a release that may change signatures (both forms are valid)                                                            | open                           |
| 18  | BIP340 vectors 15–18 sign messages that aren't 32 bytes, which the API doesn't take (4 strict skips)                                             | §7, S3            | Support any length; keep 32 bytes                                          | Keep 32 bytes (all Bitcoin uses); keep the strict skips                                                                                           | open                           |
| 19  | `PrivateKey.taproot_tweak()` returns the even-Y form; BIP341's `taproot_tweak_seckey` doesn't negate                                             | §7, S3            | Match BIP341; keep                                                         | Keep: output keys and signatures are identical; document it                                                                                       | open                           |
| 20  | High-S signatures rejected (BIP146 `LOW_S`), where Core's consensus check normalizes S                                                          | §7, S3            | Accept high S; keep rejecting                                              | Keep rejecting (standardness; a signer never needs high S)                                                                                        | open                           |
| 21  | SLIP39 extendable backups (vectors 42–45) rejected with `ValueError`                                                                             | §7, S3            | Support them; keep rejecting                                               | Keep rejecting (feature work)                                                                                                                     | open                           |
| 22  | A PSBTv2 round trip writes `PSBT_IN_SEQUENCE = 0xffffffff` for inputs without one (same meaning; Core omits it)                                  | §7, S4            | Omit it, as Core does; keep                                                | Keep (minor, same meaning); fix only with other PSBTv2 serialization work                                                                         | open                           |
| 23  | Compressed parsing drops partial signatures and final scripts without checking encoding or duplicates (documented)                               | §7, S5            | Check them anyway; keep documented                                         | Check them anyway: cheap (a set of dropped keys and the DER check), and every mode then refuses the same input                                    | open                           |
| 24  | `PSBT_OUT_TAP_TREE` kept as an unknown field; Core validates depths, leaf versions and scripts                                                   | §7, S5            | Validate as Core does; document                                            | Validate it as Core does                                                                                                                          | open                           |
| 25  | A `non_witness_utxo` that doesn't match the outpoint parses (Core rejects it while deserializing); `verify()` and the accessors catch it          | §7, S6            | Reject while parsing (and decide `PSBTView`'s case); keep                  | Reject while parsing, as Core does, including `PSBTView` stream inputs                                                                            | open                           |
| 26  | `InputScope(unknown={...})`/`OutputScope(unknown={...})` with a non-empty dict raise "Duplicated key" (parsing passes `{}`)                       | §7, S3            | Fix (copy the dict first); keep                                            | Fix it: small, and the constructor argument is public                                                                                             | open                           |
| 27  | `HDKey` tests `isinstance(self.key, ec.PrivateKey)` instead of `is_private` (`da05e5b`)                                                          | §7, S6            | Keep; go back to `is_private`                                              | Keep: the same for every key embit creates, and mypy narrows it                                                                                   | open                           |
| 28  | An all-zero internal public key aborts the ctypes bindings that load it (libsecp256k1 `ARG_CHECK`); pure Python raises `ValueError`              | §7, S7            | Refuse x = 0 in the bindings; document                                     | Document that internal structures must come from the backend (embit makes them only through it)                                                   | open                           |
| 29  | The ctypes `ecdh()` raises `RuntimeError` for an invalid scalar (unreachable through `PrivateKey.ecdh()`)                                        | §7, S7            | `ValueError` for an invalid scalar; leave                                  | `ValueError` for an invalid scalar, as the other bindings; keep `RuntimeError` for a failing hash function (pinned by `test_ecdh`)                 | open                           |
| 30  | ctypes takes integers outside [0, 2^64) modulo 2^64 (`pedersen_commit()` and others)                                                            | §7, S7            | Range checks in the bindings; leave                                        | Add range checks (PSET values come from 8-byte fields, so callers see no change)                                                                  | open                           |
| 31  | Liquid: PSET Elements fields (`0xfc`) accept duplicates; 250 of 1,298 single-duplicate variants still parse                                      | §7, S5            | Reject like the Bitcoin fields; leave                                      | Reject them (parser robustness is in scope for Liquid; Elements refuses duplicates)                                                               | open                           |
| 32  | Liquid: PSET output assets and input blinding factors parse at any length                                                                        | §7, S7            | Fixed sizes when parsing; leave                                            | Fixed sizes when parsing, as `795f4c8` did for the integer fields                                                                                 | open                           |
| 33  | Liquid: `liquid/descriptor.py` discards the results of `ec_privkey_negate()`/`ec_pubkey_negate()` (copies on CPython; MicroPython unknown)        | §7, S7            | Use the results; leave                                                     | Check the MicroPython module's semantics first, then use the returned values                                                                      | open                           |
| 34  | T9: a CI step running the MicroPython tests on f469-disco's 1.12 unix build (about 3 minutes)                                                    | T9                | Add it; leave local only                                                   | Add it: the gate already runs them locally, and CI would catch 1.12 regressions                                                                   | open                           |
| 35  | An extended descriptor `Key` passed to `sign_with()` raises `ArgumentError` "Key is not taproot" on a Taproot input when parsed outside `tr()`    | S10               | Accept it; keep                                                            | Keep (within the error contract); document it                                                                                                     | open                           |
| 36  | `test_fuzz.py` doesn't seed from BIP379's vectors (descriptor target), unlike every other stored vector file                                     | S11               | Seed from them; leave                                                      | Seed from them if M2 stays within 60 s (8 s now without coverage); measure first                                                                  | open                           |
| 37  | `Descriptor.write_to()` (from `EmbitBase`) raises `NotImplementedError`, while `serialize()` works since `9ad5fc1`                               | S11               | `DescriptorBase.write_to()` writing `serialize()`; leave                   | Add it: one method, consistent with `serialize()`                                                                                                 | open                           |
| 38  | `src/embit/**/__pycache__/` holds git-ignored `.pyc` files of CPython 3.12, 3.13 and 3.15, leftovers S9 missed                                   | S11               | Delete them; leave                                                         | Delete them (git-ignored, regenerated by 3.10; the interpreter rule)                                                                              | open, needs the user's go-ahead |
| 39  | `misc.TYPE_CHECKING` is a new module attribute without a CHANGELOG entry                                                                         | S6                | Keep; add an Added entry                                                   | Keep: a flag for type checkers, not API                                                                                                           | open                           |

## Sources

[`sources/README.md`](sources/README.md) maps every file to its upstream URL at the pinned commit; `cd hardening-notes/sources && shasum -a 256 -c SHA256SUMS` checks all 49. The repository's test vectors are separate, under `tests/tests/data/vectors/` (with their own `README.md`).

## Tools

Run everything from the repository root.

- [`gate.sh`](gate.sh): `bash hardening-notes/gate.sh`. It checks the interpreters first (Interpreters): `py310` and `.venv` must be Python 3.10, and so must the pre-commit environments under `hardening-notes/embit-hardening/pre-commit`; `micropython` must be the custom 1.12 build and `mpy-cross` 1.12's. Then black 26.3.1 from `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/py310`, MicroPython 1.12's `mpy-cross` on the changed `src` files, and, in parallel, pytest on `py310` and the MicroPython tests on 1.12. On 3.10, black warns once per run "Python 3.10 cannot parse code formatted for Python 3.14": `requires-python = ">=3.10"` makes py310 to py314 its targets, and it warns whenever the newest target is above the running Python (`_target_versions_exceed_runtime()` in black 26.3.1). CI's lint job, also on 3.10, gets the same warning, and embit has to parse on 3.10 anyway, so ignore it; never run black on another Python to silence it. It would ignore `tests/tests/test_fuzz.py` while untracked; the harness is committed since `1be0528`, so the gate runs it.

- Fuzzing (`hardening-notes/tools/`; they import the stdlib `unittest` before `tests.test_fuzz`, because `tests/unittest.py` would shadow it):
  - `fuzzdrive.py ITERS [SEED] [targets…]`: every target, timings and failures. It truncates long inputs; re-run `test_fuzz.run_target()` to get one in full.
  - `minimize.py TARGET HEX_OR_REPR`: greedy minimization of a failing input.
  - `fuzzstats.py ITERS [targets…]`: acceptance rate per target. `linecov.py coverage.json`: line coverage from a JSON report.

- Descriptors (`tools/`): `descvec.py <bips dir>` writes `hardening-notes/embit-vectors/desc.json`; `desceval.py`; `prof_desc.py` (the M5 timings).

- S8 (`scratch/s8/`; builds in `hardening-notes/embit-hardening/mp112`). Each script's docstring or header gives the command; run the MicroPython ones from outside the repository root (`cd /tmp`), as its `secp256k1/` C directory shadows MicroPython's module.
  - `build_mp112.sh`: MicroPython 1.12 from f469-disco's pins into `mp112/bin`: `mpy-cross`, `micropython` (f469-disco's unix build with its crypto usermods, nothing frozen; 80 KB stack, 2 MB heap), `micropython-32k`, and the stock port as `micropython-stock` and `micropython-stock-32k`. `patches/unix-port.patch` is applied to the checkout. Every make gets `PYTHON=` the `py310` interpreter (MicroPython's generators default to `python3`, Homebrew's 3.15 here); S9 rebuilt all five from scratch that way, with fake `python` and `python3` first on `PATH`, and nothing called them.
  - Tests on 1.12, as the gate runs them: `cd tests && MICROPYPATH=$PWD/../src:$PWD ../hardening-notes/embit-hardening/mp112/bin/micropython ./run_tests.py` (stops at the first failure). `mp_suite.py [module] [test...]` runs every test and goes on past failures; naming tests prints their tracebacks.
  - Stack: `mp_depthscan.sh <micropython> <tree>/src "<op>" [START]` with `mp_depth_ops.py` (the largest depth an operation survives, limits lifted, one process per depth); `mp_maxdepth.py` (every operation on the deepest descriptor of each shape the parser accepts).
  - Heap and time: `mp_megabytes.py N` (the long-string cases of `test_megabyte_strings_are_bounded`), `mp_multi_a.py N` (how many `multi_a()` keys parse and compile).
  - `mp_facts.py`: the 1.12 behaviour S8's bodies cite (no `BytesIO.tell()`, `zip(strict=)`, `raise ... from None`, `hashlib`, `random`, `os.urandom`); run it on `micropython` and `micropython-stock`.
  - The pure-Python backend on stock 1.12: `.venv/bin/python hardening-notes/scratch/make_mpshim.py <tree>/src`, then `scratch/mp_regressions.py` with `mp112/bin/micropython-stock` instead of `micropython`. `make_mpshim.py` rewrites the committed shim; restore it with `git checkout hardening-notes/scratch/mpshim` afterwards.

- Differential checks (`scratch/`, `tools/`): `*_gen.py`, `tools/gen_mutants.py` and `tx_mutants.py gen` write corpora (`.pkl` files in `embit-hardening/`; `desc_gen.py` writes `scratch/desc_mutants.pkl`); the `*eval*.py` and `*_mutants.py` scripts record what one tree does (`PYTHONPATH=<tree>/src`, or a `<src>` argument); run them in both trees and diff the outputs. The usage is in the docstring where there is one.

- S9 (`scratch/`):
  - `missing.py COV.json MODULE...`: a module's missing lines and partial branches from a coverage JSON report, grouped by function, with their source (T8). Make the report with the M9 command and `--cov-report=json:COV.json` (its docstring gives the command).
  - `wif_prefixes.py OUT`: what `PrivateKey.from_wif()` and a `wpkh()` descriptor make of every WIF version byte, in four forms (32 bytes, 33 with the flag 01 or 02, 31) and with a valid and a zero secret; run it in both trees (`PYTHONPATH=<tree>/src`) and diff the outputs (`a86608c`).

- S11 (`scratch/`):
  - `bip379eval.py DIR OUT`: embit against BIP379's vectors (`DIR` = `hardening-notes/embit-vectors/dl/bitcoin-bips/bip-0379` once `dl` is set up); writes every vector embit gets wrong, prints counts. 0 wrong at `55141f5`, 1,470 at `4306778`. Run it in both trees for a miniscript change (`3ab5e87`).
  - `andor_eval.py OUT`: `wsh(andor(X,pk,pk))` and `wsh(and_n(X,pk))` for 134 first arguments X, with X's type and properties; diff two trees (`4306778`).
  - Descriptor differential as S11 ran it: `PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/desc_eval_script.py OUT` in both trees (20,418 mutants of `scratch/desc_mutants.pkl`), then `diff`.
- Differential run as S10 did it: `.venv/bin/python hardening-notes/scratch/utxo_gen.py 6000` (writes `embit-hardening/utxo_corpus.pkl`, exists now), then for `T` in `src` and `head/src`: `PYTHONPATH=<T> .venv/bin/python hardening-notes/scratch/utxo_eval.py OUT` and the same with `utxo_view_eval.py`; `diff` the two outputs.
- Regression test on MicroPython against one tree: `R=$PWD; cd tests && MICROPYPATH=<tree>/src:$R/tests $R/hardening-notes/embit-hardening/mp112/bin/micropython $R/hardening-notes/scratch/s8/mp_suite.py tests.<module> <test>`.

## Environment

Prerequisites: uv (0.13.12 in S9) and its Python 3.10.22, the only CPython allowed (Interpreters); Apple clang 21 and make for libsecp256k1 and MicroPython; git and curl; the repository's `.venv`.

`hardening-notes/embit-hardening/` and `hardening-notes/embit-vectors/` are git-ignored and not part of the commits. Create only the items that are missing (an empty directory counts as missing: S11 found `embit-vectors/dl` empty and no `desc.json`; `descvec.py` on an empty `dl` writes `{}`), from the repository root; never delete or rebuild one that exists. What needs each item, and how to make it (the quiet flags hide setuptools' license warnings):

| Item                                          | Needed by                                                                                                                                                                      | Make it with                                                                                                                                                                                                                                             |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `embit-hardening/py310`                       | the gate (black, pytest), `build_mp112.sh`, `scratch/missing.py`                                                                                                               | `d=$PWD/hardening-notes/embit-hardening/py310; uv venv -q --python 3.10 $d && uv pip install -q --python $d/bin/python pip && $d/bin/python -m pip install -q --require-hashes -r constraints-dev.txt && $d/bin/python -m pip install -q --no-deps -e .` |
| `embit-hardening/mp112`                       | the gate (MicroPython tests, `mpy-cross`), `scratch/s8/`, `scratch/mp_regressions.py`                                                                                          | `bash hardening-notes/scratch/s8/build_mp112.sh`                                                                                                                                                                                                         |
| `embit-hardening/mpy-out`                     | the gate's `mpy-cross` step (it fails without it whenever a `src` file changed), `scratch/s8/mpy_check.sh`                                                                     | `mkdir -p hardening-notes/embit-hardening/mpy-out`                                                                                                                                                                                                       |
| `embit-hardening/secp-lib`                    | the libsecp256k1 suite every code commit runs, `scratch/parity_probe.py`                                                                                                       | `make -C secp256k1 && mkdir -p hardening-notes/embit-hardening/secp-lib && cp secp256k1/build/libsecp256k1_darwin_arm64.dylib hardening-notes/embit-hardening/secp-lib/libsecp256k1.dylib`                                                               |
| `embit-hardening/pre-commit`                  | commits (the black hook on 3.10); the gate checks it if present                                                                                                                | made by the first `PRE_COMMIT_HOME=... git commit`                                                                                                                                                                                                       |
| `embit-hardening/head`                        | showing a regression test fails at the previous commit (`PYTHONPATH=hardening-notes/embit-hardening/head/src`)                                                                 | `git worktree add --detach hardening-notes/embit-hardening/head HEAD`, then `git -C hardening-notes/embit-hardening/head checkout --detach <hash>`; `git worktree remove` it at the end                                                                  |
| `embit-hardening/*.pkl`                       | the differential checks (Tools)                                                                                                                                                | their `*_gen.py` scripts                                                                                                                                                                                                                                 |
| `embit-hardening/bitcoind`, `elements`        | `tests/integration` only                                                                                                                                                       | `dep_build_bitcoind.sh`, `dep_install_elementsd.sh`                                                                                                                                                                                                      |
| `embit-hardening/dist`                        | M13 (`verify_package_artifacts.py --dist-dir`)                                                                                                                                 | M13's command with `.venv/bin/python` and `--outdir hardening-notes/embit-hardening/dist`                                                                                                                                                                |
| `embit-hardening/actionlint`                  | the CI tasks                                                                                                                                                                   | below                                                                                                                                                                                                                                                    |
| `embit-vectors/dl`, `embit-vectors/desc.json` | the vector tools: `tools/descvec.py`, `desceval.py`, `psbtvec.py`; `scratch/psbtcases.py`, `bech32eval.py`, `bip340eval.py`, `bip341eval.py`, `size_exact.py`, `bip379eval.py` | `mkdir -p hardening-notes/embit-vectors/dl && cp -R hardening-notes/sources/. hardening-notes/embit-vectors/dl/ && .venv/bin/python hardening-notes/tools/descvec.py hardening-notes/embit-vectors/dl/bitcoin-bips`                                      |

- The repo `.venv` is Python 3.10.22, with black 26.3.1, ruff 0.15.11, mypy 1.19.1, pytest 9.0.3, pytest-cov 7.1.0, coverage 7.13.5 and build 1.2.2.post1 (`constraints-dev.txt`) and pre-commit 4.5.1, which the commit hook runs. Use it for ruff, mypy, build and the scratch scripts, and never recreate it; if it isn't Python 3.10, stop and tell the user.
- The ctypes backend: `DYLD_LIBRARY_PATH=/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/secp-lib` (plus `EMBIT_REQUIRE_BACKEND=1`).
- MicroPython 1.12 as f469-disco runs it (S8): `bash hardening-notes/scratch/s8/build_mp112.sh` (about 3 minutes; Tools, S8). Its prerequisites are the same clang and make and the `py310` venv, whose Python 3.10 it passes to make; f469-disco's own `make unix` also needs SDL2 for the display, which this build leaves out. Once the checkout exists, a clean rebuild takes about 30 s.
- MicroPython v1.29.0 (S5 to S7) and `mpy-cross` from PyPI are not allowed (Interpreters). S9 deleted their leftovers from `hardening-notes/embit-hardening/`: `micropython/` (a v1.29.0 clone with its builds), `tools/` (a Python 3.13 venv with `mpy-cross` 1.29.0), `mpy-cross-mac.txt` (that wheel's pin) and the 3.13 and 3.15 coverage files.
- actionlint 1.7.12, for the CI tasks (T4, T7, T9), checked against the sha256 published with the release: `cd hardening-notes/embit-hardening && curl -sSfLO https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz && echo "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f  actionlint_1.7.12_darwin_arm64.tar.gz" | shasum -a 256 -c && tar xzf actionlint_1.7.12_darwin_arm64.tar.gz actionlint`. Run `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening/actionlint` from the repository root (S5 ran this recipe). The linux_amd64 tarball's sha256 is `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8`.

- CI lint job replay (S7): a Python 3.10 venv with only `constraints-dev.txt` installed (`uv venv --python 3.10 hardening-notes/embit-hardening/ci-lint`, then pip with `--require-hashes`), running `black --check --diff src tests`, `ruff check src` and `mypy src` in a clean worktree of the commit; removed at the end of S7.

## Working conventions

- **Interpreters: Python 3.10 and the custom MicroPython 1.12 build only** ([Interpreters](#interpreters)). Run Python by path, never as `python` or `python3`; commit with `PRE_COMMIT_HOME=$PWD/hardening-notes/embit-hardening/pre-commit`.
- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core, Elements, the BIP or libsecp256k1 at a pinned commit, quoting the exact text. DO NOT add the trailer `Co-authored-by: ...`.
- If a vector or the fuzz harness exposes a bug, commit the fix first (with its own regression test and CHANGELOG entry), then the tests or harness commit.
- **After every commit, ask the user whether to stop (and update the notes) or continue.**
- **This folder is versioned on the branch.** Notes changes (this file, `HARDENING_PROMPT_CONTINUE.md`, tools, scratch scripts) go in their own commit, `hardening-notes: <imperative summary>`, never inside a fix or tests commit, and a fix commit never touches this folder. Commit the notes when a session stops. The pre-commit hook runs black on staged Python files, here too: format scripts with `hardening-notes/embit-hardening/py310/bin/python -m black` before committing them.
- CHANGELOG: stricter parsing goes under `### Changed`; wrong results (including values that don't round-trip) under `### Fixed`; new public names under `### Added`. There are two `### Fixed` headings (`[Unreleased]` and 0.8.1), so anchor edits on the preceding line. Test-only and notes commits have no entry.
- Stage by path (`git add <files>`), never `git add -A` or a blind `git add -u` (it would mix notes changes into a code commit). Check `rtk proxy git diff --cached --name-only` before every commit.
- **Write the commit message file and run `git commit` sequentially, never as parallel tool calls.** Write commit message drafts outside the repository with perl (S10), and delete them once committed.
- Every code commit, besides the gate: the libsecp256k1 suite (`DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib EMBIT_REQUIRE_BACKEND=1 hardening-notes/embit-hardening/py310/bin/python -m pytest -q -p no:cacheprovider --no-cov`), `.venv/bin/ruff check src` and `.venv/bin/python -m mypy src` for `src` changes, and for a fix, its regression test shown failing in the `head` worktree and passing with the fix, on py310 and MicroPython 1.12.
- Run pytest from the repository root: from `tests/`, `tests/unittest.py` shadows the stdlib.
- The stashes are the user's: never list, read, apply or drop them.
- Use `rtk proxy git …` whenever git output is read by a program. rtk reformats git output.
- `rtk grep` silently prints nothing for patterns with `|` alternation; use the grep tool or `/usr/bin/grep -E`.
- pytest collects module-level functions named `test_*` in test files; name helpers otherwise. Import only functions and constants from other test modules (the harness imports `vectors`, `load_json`, `LISTS`, `ROOT` and the loaded vector sets), never `TestCase` classes.
- Parallel `edit` and `view` calls on one file can race; re-read with a separate call. An `edit` whose `old_str` is an anchor line removes that line unless `new_str` repeats it.
- Never chain `git stash push`/`pop` after a command that can fail, and never pop without confirming the push created a stash. Use the worktree + `PYTHONPATH` method instead.
- Modules imported by `tests/tests/__init__.py` also run under the MicroPython unittest shim (`tests/unittest.py`): use only its assert methods (no `assertLessEqual`), avoid `bytes.hex()`, guard CPython-only imports. `test_fuzz.py` and `test_vectors_*.py` are CPython-only.
- S8: those tests must pass on MicroPython 1.12 (the gate runs them): no f-strings or variable annotations, no `BytesIO.tell()` (use `seek(0, 1)`), no `int.bit_length()` or step slices on bytes, and don't trust its `pow(a, b, m)` with large numbers (precompute). Its unix port has a 2 MB heap and an 80 KB stack: build large inputs one at a time, release big objects before the next case, and shrink sizes under `MICROPYTHON`; a test that only fits CPython says why.
- Vector tests: one `subTest` per vector; strict skips; a count check that every vector of a file was read.
- For parser and sighash changes, run a differential check (Tools, "Differential checks") and explain every difference.
- A compile before `verify()` can raise on invalid miniscript (`multi_a(1)`); exact size checks belong after the type checks.
- `.git-blame-ignore-revs` lists `3a5a9a6`. Update it if history is ever rewritten before that commit.
- S6: when a fix changes the exception an accessor raises, grep `src` for handlers of the old type (`except IndexError`): PSBTView's scan relied on one (the regression folded into `8119cfa`). For a change to PSBT accessors, run the PSBTView differential (`scratch/utxo_view_eval.py`) as well as the PSBT one.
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
- S9: a defect found while adding coverage tests gets its own fix commit before the tests of its module (`a86608c` before the `ec` tests), as in S6 and S7. A defect outside malformed input (`Witness.__hash__`) goes to the user first; when no Core, Elements, BIP or libsecp256k1 text applies, the body cites the Python reference instead (user decision).
- S11: a `cd` inside a Bash call carries over to the next call; the MicroPython runs `cd tests`, so start the following command with `cd <repository root> &&` (relative paths failed once).
- S11: inside perl `q{...}` an escape such as `\x27` stays literal; write an apostrophe as `'"'"'` in the shell-quoted perl program. Check every count and quote in a commit body against the full data, not a truncated record (S11 caught three such claims before committing).
- S11: test-only vector commits need the same file in `sources/` for `check_sources_and_vectors.sh` (check 2); that copy goes in the next `hardening-notes:` commit.
- S12: check `git branch --show-current` at the start and before each commit. Between S11 and S12 the checkout moved to a branch `teeest` (tracking `origin/teeest`), not by these sessions, and S12's four commits landed there; the user chose to fast-forward `hardening--base-pin` to it (`teeest` left as it was).
- S13: a notes commit stages only paths under `hardening-notes/`; read the `git diff --cached --name-only` list before committing (`ea06ea9` carried a deletion of `SECURITY.md`, restored by `8c1cd43`).
- S13: once a session works in a worktree (T11's `embit-hardening/t11`), the shell's directory can stay there: use absolute paths for the main checkout (`git -C <repository root>`, `<repository root>/.venv/bin/python`).

## Resume prompt (paste into the next run)

Continue the embit hardening task in `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit` on branch `hardening--base-pin`.

First read `hardening-notes/README.md` (the continuation notes) and `hardening-notes/HARDENING_PROMPT_CONTINUE.md` (the task, with its status).

Recreate `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-hardening` and `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit/hardening-notes/embit-vectors` if they are gone (the "Environment" section of `hardening-notes/README.md`), check that the gate (`bash hardening-notes/gate.sh`) is green, then work through the "Next steps" of `hardening-notes/README.md` in order.

Use only Python 3.10 and the custom MicroPython 1.12 build, never any other interpreter (the "Interpreters" section of `hardening-notes/README.md`).

The rules are:

(1) One defect per commit, each with its regression test, CHANGELOG entry and Core/BIP citation; run the gate before every commit; don't push.

(2) After every commit ask user if we should stop and update the notes or continue. When you stop, update the ↳ annotations in `hardening-notes/HARDENING_PROMPT_CONTINUE.md` and the continuation notes in `hardening-notes/README.md`, and commit them on their own as `hardening-notes: ...`.
