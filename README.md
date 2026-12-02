# embit

A minimal bitcoin library for MicroPython and Python 3.10+ with a focus on embedded systems.

Should remain minimal to fit in a microcontroller. Also easy to audit.

Examples can be found in [`examples/`](./examples) folder.

Documentation: https://embit.rocks/

Support the project: `bc1qd4flfrxjctls9ya244u39hd67pcprhvka723gv`

# Requirements

## MicroPython

Requires a custom MicroPython build with extended [`hashlib`](https://github.com/diybitcoinhardware/f469-disco/tree/master/usermods/uhashlib) module and [`secp256k1`](https://github.com/diybitcoinhardware/secp256k1-embedded) bindings.

To install copy the content of `embit` folder to the board. To save some space you can remove files `embit/util/ctypes_secp256k1.py` and `embit/util/pyhashlib.py` - they are used only in CPython.

## Python 3

On macOS, create a virtual environment if one does not already exist in the
current directory:

```sh
uv venv
```

Activate it and install:

```sh
source .venv/bin/activate
```

```sh
uv pip install embit
```

For an editable install and development tools, see [Development](#development).

Bitcoin PSBT fee calculation and signing verify previous-transaction proofs by
default. Witness-only PSBTs need complete previous transactions before offline
fee approval, unless every input is Taproot and no signature uses ANYONECANPAY.
See [Signing is not fee approval](./docs/api/psbt.md) for the security
model, streaming workflow, and explicitly unchecked compatibility option.

PyPI artifacts are pure Python and do not bundle prebuilt `libsecp256k1` binaries.
If a compatible system `libsecp256k1` is installed, `embit` can use the ctypes backend.
If no compatible system library is available, `embit` automatically falls back to the pure Python implementation.
ctypes library discovery order is:

1. `secp256k1/secp256k1-zkp/.libs` (repo-local build outputs)
2. system loader (`libsecp256k1`)
3. system loader (`secp256k1`)
4. `src/embit/util/prebuilt/*` (compatibility-only path; no binaries are shipped in package artifacts)

To build and install `libsecp256k1` locally, see: [Building secp256k1 for `embit`](/secp256k1/README.md).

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

`embit` assumes English and does not include the other wordlists in order to keep this as slim as possible.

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

# Development

On macOS, from the repository root, create a virtual environment if one does not
already exist in the current directory:

```sh
uv venv
```

Activate it and install:

```sh
source .venv/bin/activate
```

```sh
uv pip install --require-hashes -r constraints-dev.txt
```

```sh
uv pip install --no-deps -e .
```

Install pre-commit hook:

```sh
pre-commit install
```

Run the CPython test suite (the same command used in CI):

```sh
pytest
```

The suite includes `tests/tests/test_fuzz.py`, which mutates the test fixtures
and the official test vectors and checks that the parsers of untrusted input
raise only `EmbitError` or `ValueError`, return usable results and take less
than a second per input. It runs 3000 mutants per parser; `EMBIT_FUZZ_ITERS`
sets another number and `EMBIT_FUZZ_SEED` another deterministic run:

```sh
EMBIT_FUZZ_ITERS=200000 pytest tests/tests/test_fuzz.py
```

Tests of the libsecp256k1 backend (the ctypes bindings, ECDH, Liquid and
threading) skip when no library loads, and the rest of the suite runs on the
pure-Python backend. With `EMBIT_REQUIRE_BACKEND=1` they fail instead, so a run
meant to test the library can't pass without it, as in the CI job that builds
it (to build and install it, see
[Building secp256k1 for `embit`](/secp256k1/README.md)):

```sh
EMBIT_REQUIRE_BACKEND=1 pytest -rs
```

Run the tests with MicroPython (requires the custom MicroPython build described
above):

```sh
(cd tests && micropython ./run_tests.py)
```

f469-disco's unix port is such a build: its `make unix` builds the firmware's
MicroPython 1.12 with its `secp256k1` and `hashlib` modules (the display module
needs SDL2) into `bin/micropython_unix`, which runs these tests as above.

The f469-disco firmware freezes embit with the `mpy-cross` of MicroPython 1.12,
which can't parse variable annotations (`x: int = 0`, `self.x: int | None = None`,
`NAME: str`): write their types as `# type:` comments, which mypy reads. The
`micropython` CI job compiles the frozen modules with that `mpy-cross`.

Tests that MicroPython runs (the modules `tests/tests/__init__.py` imports) must
pass on 1.12 too, whose unix port has a 2 MB heap and an 80 KB stack: no
f-strings, `bytes.hex()` or `BytesIO.tell()` (use `seek(0, 1)`), and inputs of a
megabyte or a thousand keys need a smaller size when `sys.implementation.name` is
`"micropython"`.

Build distributions and inspect their contents:

```sh
uv build --sdist --wheel
python tools/package_inspect.py
```

This helper prints selected package metadata (`Name`, `Version`, `Requires-Python`,
dependencies/extras, project URLs) and full file lists for both artifacts.
