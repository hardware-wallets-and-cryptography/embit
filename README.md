# embit

A minimal Bitcoin library for MicroPython and CPython 3.10+, focused on embedded systems.

Designed to stay small enough for a microcontroller and easy to audit.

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

Check the installed version (venv must be active):

```sh
python -c "import importlib.metadata as m; print(m.version('embit'))"
```

It should print the `version` from `pyproject.toml`. If it prints an old version, re-run the install command above.

Install pre-commit hook:

```sh
pre-commit install
```

### Testing

Once your virtual environment is activated, run the CPython test suite using the same command as CI:

```sh
pytest
```

Inspect built package contents (latest wheel and sdist from `dist/`):

```sh
python tools/package_inspect.py
```

This helper prints selected package metadata (`Name`, `Version`, `Requires-Python`,
dependencies/extras, project URLs) and full file lists for both artifacts.
