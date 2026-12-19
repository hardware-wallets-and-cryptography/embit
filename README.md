# embit

A minimal Bitcoin library for MicroPython and CPython 3.10+, focused on embedded systems.

Designed to stay small enough for a microcontroller and easy to audit.

## What embit is for

- **The signing core of hardware wallets.** embit runs inside air-gapped signers such as [Specter DIY](https://github.com/cryptoadvance/specter-diy) (MicroPython on an STM32F469 board). It holds the seed and treats everything from the host as untrusted.
- **One codebase, two runtimes.** The same pure-Python code runs on MicroPython and on CPython 3.10+, so wallets and desktop tools share one implementation. It has no runtime dependencies.
- **Keys and backups.** It handles BIP39 mnemonics (including non-English wordlists), BIP32 extended keys, SLIP39 Shamir shares and WIF private keys.
- **Scripts and addresses.** It covers legacy, SegWit and Taproot outputs, output descriptors and miniscript, and bech32, bech32m and base58 encodings.
- **Transactions and PSBTs.** It parses, builds and signs raw transactions and PSBTs (BIP174, BIP370, BIP371), with legacy, SegWit and Taproot sighashes. `PSBTView` streams a PSBT, for example from an SD card, without loading it into RAM.
- **Fee safety.** Previous transactions are verified before a fee is approved or an input is signed ([docs/api/psbt.md](./docs/api/psbt.md)).
- **Signatures.** ECDSA and BIP340 Schnorr signatures use secp256k1 through a C module on MicroPython, `libsecp256k1` through ctypes on CPython, or a slower pure-Python fallback.
- **Robust parsing.** Malformed input raises only `EmbitError` or `ValueError`, within named size and depth limits. Fuzzing and the official BIP test vectors check this ([Errors and limits](./docs/api/README.md#errors-and-limits)).
- **Liquid (experimental).** It supports confidential transactions, PSETs and blinded descriptors for the Liquid sidechain.
- **What it is not.** It is not a Bitcoin node or a Bitcoin wallet application: there is no networking and no storage. In the pure-Python secp256k1 backend, how long signing or key derivation takes depends on the private key, so someone who can time it precisely could learn parts of the key (a timing side channel). Use the C module or `libsecp256k1`, which avoid this, wherever real keys are handled.

Examples: see [`examples/`](./examples) folder.

Documentation: [docs/README.md](./docs/README.md)

Support original project maintainer: `bc1qd4flfrxjctls9ya244u39hd67pcprhvka723gv`

## Requirements

Which interpreter you need depends on where embit runs:

| Task                                                                                         | Interpreter                                                           |
| -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Use embit in a desktop or server app                                                         | CPython 3.10+                                                         |
| Develop embit: `pytest`, Black, ruff, mypy, packaging                                        | CPython 3.10+ (3.10 matches CI lint jobs)                             |
| Run embit on a hardware wallet board                                                         | MicroPython (custom firmware build needed)                            |
| Test firmware code on a computer without the board (f469-disco `make test`, `make simulate`) | MicroPython Unix port                                                 |
| Build or flash the firmware (f469-disco)                                                     | CPython (build and flashing tools only; embit itself is not imported) |

### CPython (Python 3)

Set up and activate a virtual environment.

Create the virtual environment (if one does not already exist):

```sh
uv venv
```

Activate the environment:

```sh
source .venv/bin/activate
```

Install embit from PyPI:

```sh
uv pip install embit
```

PyPI artifacts are pure Python and do not bundle prebuilt `libsecp256k1` binaries.
If a compatible system `libsecp256k1` is installed, embit uses it through the ctypes backend, which is faster.
Otherwise embit falls back to the pure-Python implementation, which is slower but works the same.

ctypes library discovery order is:

1. `secp256k1/secp256k1-zkp/.libs` (repo-local build outputs)
2. system loader (`libsecp256k1`)
3. system loader (`secp256k1`)
4. `src/embit/util/prebuilt/*` (compatibility-only path; no binaries are shipped in package artifacts)

To build and install `libsecp256k1` locally, see: [Building secp256k1 for embit](./secp256k1/README.md).

For the local checkout and development tools, see [Development](#development).

### MicroPython

The Python 3.10+ requirement applies only to CPython. MicroPython has its own requirements.

The board must run a custom MicroPython firmware with two C modules built in:

- extended [`hashlib`](https://github.com/hardware-wallets-and-cryptography/f469-disco/tree/master/usermods/uhashlib) (the `uhashlib` usermod)
- [`secp256k1`](https://github.com/hardware-wallets-and-cryptography/diybitcoinhardware--secp256k1-embedded) bindings

Stock MicroPython firmware will not work.

To install embit, copy the `src/embit` folder (`.py` files) to the board's filesystem. You can leave out `embit/util/` to save space. It holds CPython-only backends: the ctypes and pure-Python `secp256k1`, and the pure-Python RIPEMD-160. On MicroPython, embit uses the C modules instead.

## Using non-English BIP39 wordlists

[BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039/bip-0039-wordlists.md) defines wordlists for:

- English
- Japanese
- Korean
- Spanish
- Chinese (Simplified)
- Chinese (Traditional)
- French
- Italian
- Czech
- Portuguese

embit assumes English and does not include the other wordlists in order to keep this as slim as possible.

However, you can override this default by providing an alternate wordlist to any of the mnemonic-handling methods:

```
spanish_wordlist = [
    "ábaco",
    "abdomen",
    "abeja",
    "abierto",
    "abogado",
    "abono",
    "aborto",
    "abrazo",
    "abrir",
    "abuelo",
    ...
]

mnemonic_is_valid(mnemonic, wordlist=spanish_wordlist)
mnemonic_to_seed(mnemonic, wordlist=spanish_wordlist)
mnemonic_to_bytes(mnemonic, wordlist=spanish_wordlist)
mnemonic_from_bytes(bytes_data, wordlist=spanish_wordlist)
```

## Development

### Environment

From the repository root, set up and activate a virtual environment.

Pin Python 3.10, the lowest supported version (matches the CI lint jobs):

```sh
uv python pin 3.10
```

Create the virtual environment (if one does not already exist):

```sh
uv venv
```

Activate the environment:

```sh
source .venv/bin/activate
```

Install dependencies:

```sh
uv pip install --require-hashes -r constraints-dev.txt
```

Install embit in editable mode (required for running tests):

```sh
uv pip install --no-deps -e .
```

Install pre-commit hook:

```sh
pre-commit install
```

### Testing

Once your virtual environment is activated, run the CPython test suite using the same command as CI:

```sh
pytest
```

Tests of the `libsecp256k1` backend (the ctypes bindings, ECDH, Liquid and
threading) skip when no library loads, and the rest of the suite runs on the
pure-Python backend. With `EMBIT_REQUIRE_BACKEND=1` they fail instead, so a run
meant to test the library can't pass without it, as in the CI job that builds
it (to build and install it, see [Building secp256k1 for `embit`](/secp256k1/README.md)):

```sh
EMBIT_REQUIRE_BACKEND=1 pytest -rs
```

#### Point embit at a library built in the tree

`make -C secp256k1` builds the library as
`secp256k1/build/libsecp256k1_<os>_<arch>.<dylib|so>`. embit's loader
(`src/embit/util/ctypes_secp256k1.py`) looks only in
`secp256k1/secp256k1-zkp/.libs/`, the system library path and
`src/embit/util/prebuilt/`, so it does not find that file. To use it without
copying it into the tree or the system, link it under a temporary directory and
put that directory on the loader path for the shell session.

macOS (Apple silicon; use your `<os>_<arch>` name otherwise):

```sh
mkdir -p "$TMPDIR/embit-zkp"
ln -sf "$PWD/secp256k1/build/libsecp256k1_darwin_arm64.dylib" "$TMPDIR/embit-zkp/libsecp256k1.dylib"
export DYLD_LIBRARY_PATH="$TMPDIR/embit-zkp"
```

Linux (use `LD_LIBRARY_PATH` and the `.so` file):

```sh
mkdir -p "${TMPDIR:-/tmp}/embit-zkp"
ln -sf "$PWD"/secp256k1/build/libsecp256k1_linux_*.so "${TMPDIR:-/tmp}/embit-zkp/libsecp256k1.so"
export LD_LIBRARY_PATH="${TMPDIR:-/tmp}/embit-zkp"
```

Check that the backend loads. It should print `True`:

```sh
python -c "from embit.util import secp256k1 as s; print(hasattr(s, 'pedersen_blind_generator_blind_sum'))"
```

Without the library, `tests/test_pset.py::test_selfblind` skips: it blinds a
PSET with `PSET.blind()`, which needs the secp256k1-zkp backend.

The suite includes `tests/tests/test_fuzz.py`, which mutates the test fixtures
and the official test vectors and checks that the parsers of untrusted input
raise only `EmbitError` or `ValueError`, return usable results and take less
than a second per input. It runs 3000 mutants per parser; `EMBIT_FUZZ_ITERS`
sets another number and `EMBIT_FUZZ_SEED` another deterministic run. The
coverage threshold in `pyproject.toml` applies to every pytest run, so a run of
some of the test files needs `--no-cov`:

```sh
EMBIT_FUZZ_ITERS=200000 pytest --no-cov tests/tests/test_fuzz.py
```

### Build custom MicroPython 1.12:

From the repository root, run:

```sh
bash hardening-notes/scratch/s8/build_mp112.sh
```

This takes about three minutes on a typical machine, needs network access to
clone/update the pinned f469-disco and MicroPython repositories, and requires
the host C build tools and `make`. It produces `mpy-cross` plus four Unix
binaries in `hardening-notes/embit-hardening/mp112/bin/`: the f469-disco
simulator and stock builds, each at the default and 32 KB MicroPython stack
limits. The script applies the local Unix-port patch described in
[`patches/README.md`](./hardening-notes/scratch/s8/patches/README.md); these
are host-side test builds, not firmware builds. The patch removes the Unix
port's LVGL roots, so this configuration does not test the display usermod.

f469-disco's Unix port is such a build: its `make unix` builds the firmware's
MicroPython 1.12 with its `secp256k1` and `hashlib` modules (the display module
needs SDL2) into `bin/micropython_unix`, which runs these tests as above.

The f469-disco firmware freezes embit with the `mpy-cross` of MicroPython 1.12,
which can't parse variable annotations (`x: int = 0`, `self.x: int | None = None`,
`NAME: str`): write their types as `# type:` comments, which mypy reads. The
`micropython` CI job compiles the frozen modules with that `mpy-cross`.

Tests that MicroPython runs (the modules `tests/tests/__init__.py` imports) must
pass on 1.12 too, whose Unix port has a 2 MB heap and an 80 KB stack: no
f-strings, `bytes.hex()` or `BytesIO.tell()` (use `seek(0, 1)`), and inputs of a
megabyte or a thousand keys need a smaller size when `sys.implementation.name` is
`"micropython"`.

#### Run the tests with custom MicroPython build:

From the repository root, define a helper that runs MicroPython from `tests/`.
Keep the same shell open for the commands below:

```sh
ROOT=$PWD && \
MP="$ROOT/hardening-notes/embit-hardening/mp112/bin/micropython" && \
mpt() { (cd "$ROOT/tests" && MICROPYPATH="$ROOT/src:$ROOT/tests" "$MP" "$@"); }
```

```sh
mpt ./run_tests.py
```

For a diagnostic run that continues after individual test failures and prints
per-test results, use [`mp_suite.py`](./hardening-notes/scratch/s8/mp_suite.py)
instead:

```sh
mpt ../hardening-notes/scratch/s8/mp_suite.py
```

#### Run the integration tests (regtest Bitcoin Core and Elements):

`tests/integration` signs PSBTs and PSETs with embit and has regtest nodes
finalize and accept them. CI does not run it. It needs `bitcoind` and
`elementsd` on `PATH`:

- `bitcoind`: Bitcoin Core v29.5 with legacy-wallet support, built by
  `bash hardening-notes/dep_build_bitcoind.sh`; see
  [`hardening-notes/dep_bitcoind.md`](./hardening-notes/dep_bitcoind.md) for the version
  history and the test changes it needed;
- `elementsd`: the Elements 23.3.4 release binary; see
  [`hardening-notes/dep_elementsd.md`](./hardening-notes/dep_elementsd.md).

```sh
export PATH="$PWD/hardening-notes/embit-hardening/elements/elements-23.3.4/bin:$PWD/hardening-notes/embit-hardening/bitcoind/bin:$PATH"
```

```sh
(cd tests/integration && python run_tests.py)
```

```
Ran 5 tests
```

`tests/test_psbt.py` passes against v29.5 (3 tests), and `tests/test_pset.py`
against Elements 23.3.4 except `test_selfblind`. That test needs the
secp256k1-zkp backend and skips without it; to run it, see
[Point embit at a library built in the tree](#point-embit-at-a-library-built-in-the-tree).

### Build distributions and inspect their contents:

```sh
uv build --sdist --wheel
```

Inspect built package contents (latest wheel and sdist from `dist/`):

```sh
python tools/package_inspect.py
```

This helper prints selected package metadata (`Name`, `Version`, `Requires-Python`,
dependencies/extras, project URLs) and full file lists for both artifacts.
