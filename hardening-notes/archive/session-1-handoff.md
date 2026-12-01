# embit hardening: continuation notes (end of session 1, 2026-11-25)

The task is `HARDENING_PROMPT.md` in the repo root: the original prompt plus per-item status and commit evidence. It is untracked and must never be committed.

## State

- Repo: `/Users/anton.yurovskykh/Documents/Anton/bit/specter/embit`.
- Branch: `hardening/hardening-robustness-new`, created from `dev-split-6ed1571236` (`0358ac7`). HEAD is `2279338`, 25 commits, nothing pushed.
- Working tree: clean except two untracked files, `tests/tests/test_fuzz.py` (harness, waiting to be committed) and `HARDENING_PROMPT.md`.
- `git stash list` shows 3 stashes that predate this work. They are the user's; leave them alone.
- The interrupted step (multisig key limits) wrote nothing. Redo it; it is next step 1.
- Green at HEAD:
  - pytest: 204 passed / 17 skipped on 3.10, 3.13 and 3.15.
  - `black --check src tests` is clean.
  - `mpy-cross` compiles all 49 files.
  - `pytest tests/tests/test_fuzz.py`: 23 passed in 0.95 s.
- For the report, use `git log --oneline dev-split-6ed1571236..HEAD`. `dev` is an older branch at `2b375a3`.

## Commits (oldest first)

```
6d208d2 style: format src and tests with black 26.3.1                         T1/M7
1b7c401 style: skip the black formatting commit in git blame                  T1
289afba ci: check formatting with black                                       M7 (new lint job)
bd639f7 compact: raise ValueError and reject non-canonical integers           D2
14de528 compact, script, transaction, psbt, psbtview: bound lengths by MAX_SIZE  D1
4557dd3 psbt: stop reading Taproot leaf hashes at the end of the value        new
192ed3b psbt, psbtview: require one amount and script per PSBTv2 output       D3
dbe282a bip32: reject extended keys shorter than 78 bytes with HDError        D4
f26fc96 bip32, descriptor: reject empty and out-of-range derivation elements  D5
2d989e9 descriptor: limit miniscript nesting to 16 levels                     D6
a70e295 descriptor: reject Taproot trees deeper than 128 levels               D11
db32a87 bip32: raise HDError before deriving past depth 255                   D12
1206b87 ec: reject DER signatures shorter than two bytes with ECError         fuzzer
45bbd80 script: reject base58 addresses with unknown prefixes or bad lengths  D8
3c56ad1 script: accept uppercase bech32 addresses                             new
5fbe1e8 slip39: check share length and raise ValueError for bad padding       fuzzer
4cd5537 slip39: raise ValueError for inconsistent share sets                  fuzzer/review
6b251d7 liquid: reject truncated fields in Liquid transactions                fuzzer
cd39430 liquid: require fixed sizes for PSET integer fields                   fuzzer
125305b psbt, transaction, script, descriptor: stop sharing mutable defaults  D7
ee66cd0 slip39: don't pad share values that fill whole words                  fuzzer
ac06f60 base, hashes, util, liquid: narrow bare except clauses                D9
f77913f util: generate pure-Python keys from the OS random source             D10
e46d69e base58: reject strings longer than 1000 characters before decoding    M5
2279338 misc, descriptor: parse long descriptors in linear time               M5
```

`HARDENING_PROMPT.md` maps each defect to its regression test.

## Next steps, in order

1. **Multisig key limits** (interrupted; nothing written).
   - In `descriptor/miniscript.py`, add `Miniscript.MAX_KEYS = None`.
   - Set `Multi.MAX_KEYS = 20` (Core `MAX_PUBKEYS_PER_MULTISIG`; `Sortedmulti` inherits it) and `MultiA.MAX_KEYS = 999` (`MAX_PUBKEYS_PER_MULTI_A`; `SortedmultiA` inherits it).
   - In `read_arguments`, in the `NARGS is None` loop, raise `MiniscriptError` when a `,` arrives and `len(args) > MAX_KEYS`. `args[0]` is the threshold.
   - Test `test_regressions::test_multisig_key_limits`: 20 and 999 keys pass, 21 and 1000 fail, for `multi`, `sortedmulti`, and `multi_a` inside `tr()`.
   - Add a CHANGELOG Changed entry. This also fixes the 1 MB `multi(...)` case, currently 2.3 s.
2. **Review findings to verify and fix, one commit each.**
   - a. **PSBTv2 counts are unbounded.**
     - `PSBT.parse_unknowns` pre-allocates `[PSBTIN_CLS() for _ in range(compact.from_bytes(count))]`, and the same for outputs.
     - `PSBTView._scan_inputs` runs `bytearray(self.num_inputs)` before `_pin_inputs()` has validated the count. A huge `PSBT_GLOBAL_INPUT_COUNT` should then make `fee()`, `verify()` and signing raise `MemoryError` or `OverflowError`.
     - Fix: bound the counts by `compact.MAX_SIZE`, create scopes while reading and stop at the first short read, and pin inputs before allocating the facts.
     - ⚠️ Before the fix, never call `PSBT.parse` with a count of 10^6 or more: it allocates one scope per declared input. Probe through the view (count 2^40 or 2^63), or with small counts and a timer.
   - b. **M5 is still open for descriptors with thousands of keys.**
     - 1 MB of `wsh(thresh(1,pk(K),s:pk(K),...))` takes ~2.5 s. Pure-Python key parsing costs ~150–200 µs per key, mostly point decompression. A balanced taptree with ~15k leaves is just as slow.
     - This needs a justified bound. Options: an argument limit per fragment (tapscript `MAX_STACK_SIZE` 1000, the P2WSH 201-op limit), a global key count, or a length limit. Add the case to `test_parsing::test_megabyte_strings_are_bounded`.
   - c. **`Descriptor.from_string` ignores the checksum.** `wpkh(...)#xxxxxxxx` parses. BIP380 requires a checksum, when present, to be valid. The T6 BIP380 vectors will expose this.
3. **T2, the fuzz harness.**
   - Re-run the campaign: `python files/fuzzdrive.py 20000 <seed>` with seeds 10–12 took ~73 s per seed. It was all green after `ee66cd0`.
   - Raise the default `EMBIT_FUZZ_ITERS`. 300 takes 0.95 s and the budget is 60 s, so ~3000 fits.
   - Add the T6 vectors as seeds, then commit `tests/tests/test_fuzz.py`. It is CPython-only: never import it in `tests/tests/__init__.py`.
   - Then run M3 with `EMBIT_FUZZ_ITERS=200000`, estimated ~12 minutes.
   - The harness doesn't yet exercise the `PSBTView` signing paths. `PSETView.fee` is skipped on purpose: Liquid fees are explicit outputs.
4. **Section 7, BIP39 NFKD.** Add a test pinning that `mnemonic_to_seed` does not normalize: the NFC and NFD forms of a non-ASCII passphrase give different seeds.
5. **T4, ruff (220 errors now).**
   - All 140 F403/F405 come from `liquid/pset.py` (84), `liquid/psetview.py` (32) and `liquid/transaction.py` (24). Replace those star imports with explicit ones; `per-file-ignores` are allowed only for the backend module `util/secp256k1.py`, which already has a file-level `# ruff: noqa: F403`.
   - Fix the rest:
     - E501 (23).
     - B007 (22): rename the loop variables to `_`.
     - F401 (13): check for re-exports first.
     - E741 (9).
     - B905 (3): ignore globally in `pyproject.toml`.
     - E713 (3), E731 (2), F841 (2).
     - B904 (1): `raise ... from e`, which compiles with `mpy-cross` 1.29.
     - E401 (1), E721 (1).
   - Add ruff to the CI `lint` job and delete the TODO in the `tests` job.
6. **T5, mypy (253 errors now: 135 outside `liquid/`, 118 inside).**
   - At baseline there were 134 outside and 122 inside; the prompt's "`liquid/` 134" doesn't match the error count.
   - Prefer real fixes. At most 15 new `# type: ignore`, each with its code and a reason.
   - Add a `liquid/` override plus a CI step that keeps `liquid/` at or below 134.
7. **T6, official vectors.**
   - Typed-in copies already exist: BIP32 1–5 (`test_bip32.py`), BIP39 (`test_bip39.py`, from trezor python-mnemonic), part of SLIP39 (`test_slip39.py`), part of BIP173/350 (`test_bech32.py`) and part of BIP174 (`test_psbt.py`).
   - Still missing: BIP340 CSV, BIP341 `wallet-test-vectors.json`, BIP370/371 PSBTs, BIP380–386 descriptors, and the complete BIP39 and SLIP39 `vectors.json` files.
   - Store them under `tests/tests/data/vectors/<source>/`, with a README giving the URL, commit SHA and sha256 of each file. `MANIFEST.in` prunes `tests`; confirm the wheel is unaffected via M13.
8. **T7, backend CI.**
   - Check out with `submodules: recursive`, then `make -C secp256k1`.
   - Install `secp256k1/build/libsecp256k1_linux_x86_64.so` as `/usr/local/lib/libsecp256k1.so` and run `ldconfig`. The loader tries the repo's `.libs` first, then `ctypes.util.find_library`.
   - With `EMBIT_REQUIRE_BACKEND=1`, the skip helpers in `test_bindings`, `test_ecdh`, `test_liquid` and `test_threading` must fail instead of skipping.
   - Add `test_backend_parity.py`.
   - Local check: `DYLD_LIBRARY_PATH=/tmp/embit-hardening/secp-lib pytest -rs` gave 197 passed, 0 skipped at baseline, with `ctypes_secp256k1` at 72.35% (target 75%).
9. **T8, coverage (75.28% line now, 4713/6261).**
   - In the pure-Python job, `ctypes_secp256k1.py` (698 statements, ~10% covered without the library) caps the total at ~90%. Reaching 85% needs ~94.5% everywhere else, so this is a likely "not reached"; report it with evidence.
   - Below target now:
     - bip32 84.0, compact 93.0, ec 93.7, psbt 91.1, psbtview 88.9, script 91.3, transaction 89.4.
     - descriptor/base 58.3, descriptor 75.8, miniscript 72.3, taptree 78.6.
10. **T9, the `mpy-cross` CI step.**
    - Pin `mpy-cross==1.29.0.post2`. The manylinux1_x86_64 wheel's sha256 is `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`.
    - pip accepts `--hash` only in a requirements file, so write one in the step.
11. **T10, docs.** Add the "Errors and limits" section to `docs/api/README.md`:
    - `compact.MAX_SIZE` and `compact.read_size`.
    - `MAX_MINISCRIPT_DEPTH` (16) and `MAX_TAPTREE_DEPTH` (128).
    - `base58.MAX_DECODE_LENGTH` (1000).
    - Miniscript numbers up to 2^31−1, and the multisig key limits.

    CHANGELOG already has an entry for every commit.
12. **T11 and the final report.** Verify M1–M13 from a fresh clone, then write the report per section 9.

## Decisions made (justify in the report)

- **Miniscript depth 16, not the suggested 100.** Maximum nesting before `RuntimeError` on MicroPython v1.29.0 (unix port), with each depth's commit-time measurements:
  - 32,000-byte stack, `and_v` chain: parse 39, verify 26, compile 29, `str` 22, `len` 16, `keys` 21, `to_public` 29. Wrapper chain: compile 16, `len` 16.
  - 80 KB default stack, `and_v` chain: parse 104, verify 72, compile 84, `str` 60, `len` 47.
  - Specter DIY (STM32F469; `diybitcoinhardware/micropython@6bdf1b6`, `stm32f469xi.ld`) has a 16 KB stack.
- **Taptree depth 128** comes from consensus and was kept, although MicroPython recursion fails sooner: on the 32 KB stack, `str()` of a tree at ~25 levels and other operations at ~33.
- Other choices:
  - A base58 cap of 1000 characters. Miniscript numbers are at most 2^31−1.
  - PSET outputs may omit the amount and script, as Elements' `doc/pset.mediawiki` allows.
  - A SLIP39 group index ≥ the group count is accepted, as in the reference implementation.
  - Uppercase bech32 is accepted (BIP173).

## Decisions needed (candidates for the report)

- The four section 7 items: NFKD, the submodule URL check, witness versions 2–16, and deviations.
- Taptree depth versus the MicroPython stack: iterative traversal, or a lower limit on the device.
- Depth 16 rejects deeper miniscript that parsed before on CPython.
- A bound for descriptors with thousands of keys (M5).
- How strict checksum validation should be: reject an invalid checksum, or keep ignoring it.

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

- The repo `.venv` is Python 3.15.2. Use it, never recreate it. Tools are pinned: ruff 0.15.11, black 26.3.1, mypy 1.19.1, pytest 9.0.3, coverage 7.13.5.
- The MicroPython v1.29.0 unix port is at `/tmp/embit-hardening/micropython/ports/unix/build-standard/micropython`; a 32,000-byte-stack build is at `build-stack32k/micropython`. To rebuild:
  - `git clone --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git`, then `make -C mpy-cross`.
  - In `ports/unix`: `make submodules`, then `make MICROPY_PY_FFI=0`.
  - For the 32 KB build, add `BUILD=build-stack32k CFLAGS_EXTRA="-DUNIX_STACK_MULTIPLIER=4/5"`.
  - The stubs in `/tmp/embit-hardening/mpstub` and the script `mp_depth2.py` are for measurement only.
- actionlint 1.7.12, checksum-verified, is at `/tmp/embit-hardening/actionlint`.
- Helper scripts are in this folder (`.../session-state/9ffcf950-.../files/`):
  - `gate.sh`: black, `mpy-cross` on the changed `src` files, and pytest on 3.10 and 3.15 in parallel. It ignores `test_fuzz.py` while untracked. It does not run 3.13; run that before reporting M1.
  - `fuzzdrive.py ITERS [SEED] [targets…]`: timing per target and failures grouped by class.
  - `fuzzstats.py ITERS [targets…]`: share of mutants each target accepts.
  - `minimize.py TARGET INPUT`: delta-debugging minimizer.
  - `linecov.py coverage.json`: line coverage per module, with target markers.
  - The fuzz scripts import the stdlib `unittest` before `tests.test_fuzz`, because `tests/unittest.py` would shadow it.

## Working conventions used

- One defect per commit. The fix, its regression test, the CHANGELOG `[Unreleased]` entry and any docs go in together. The body explains why and cites Core or the BIP. Add the trailer `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.
- Show that the test fails without the fix: `git stash push -q -- src`, run the test, then `git stash pop -q`. After any interruption, check `git stash list`.
- Stage with `git add -u` plus new files by name. Never `git add -A`: it would add `HARDENING_PROMPT.md` and the harness.
- Check `git diff --cached --name-only` before every commit. On 2026-11-25 both untracked files were found staged without any `git add` from this session, probably by the editor. They were unstaged with `git restore --staged`.
- The pre-commit hook runs black.
- CHANGELOG has two `### Fixed` headings, for `[Unreleased]` and for 0.8.1. Insert above `## [0.8.2]`.
- Modules imported by `tests/tests/__init__.py` also run under MicroPython's unittest shim (`tests/unittest.py`, via `tests/run_tests.py`). Use only the assert methods it implements; it has no `assertLessEqual`. Avoid `bytes.hex()`; `test_parsing.py` has a `clock()` helper with a MicroPython fallback. Liquid-only tests go in `test_psetview.py` or `test_liquid.py`.
- `.git-blame-ignore-revs` lists `6d208d2`. Update it if history is rewritten.
