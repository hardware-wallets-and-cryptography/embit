# embit

A minimal Bitcoin library for MicroPython and Python 3.10+ with a focus
on embedded systems.

Should remain minimal to fit on a microcontroller. Also easy to audit.

Examples can be found in the [`examples/`](./examples) folder.

Support the original project's maintainer: `bc1qd4flfrxjctls9ya244u39hd67pcprhvka723gv`

## Requirements

### MicroPython

To use embit on a MicroPython device, you need a custom firmware build with the extended
[`hashlib`](https://github.com/hardware-wallets-and-cryptography/f469-disco/tree/master/usermods/uhashlib) module
and [`secp256k1`](https://github.com/hardware-wallets-and-cryptography/diybitcoinhardware--secp256k1-embedded) bindings.

To install embit, copy the contents of the `embit` folder to the board. To save space,
you can remove `embit/util/ctypes_secp256k1.py` and `embit/util/pyhashlib.py`, as they
are used only in CPython.

### Python 3

The library supports Python 3.10. To use Python 3.10 with `uv`, run this from the
repository root:

```sh
uv python pin 3.10
```

This writes `.python-version`, which `uv` uses when creating the environment.
It does not change an existing `.venv`; check its Python version before reusing it.

Create an environment (if one does not already exist):

```sh
uv venv
```

Activate it:

```sh
source .venv/bin/activate
```

Install `embit`:

```sh
uv pip install embit
```

This installs `embit` from PyPI. For the local checkout and development tools,
see [Development](#development). The optional hardening gate uses a separate
environment, described below.

PyPI artifacts are pure Python and do not bundle prebuilt `libsecp256k1` binaries.
If a compatible system `libsecp256k1` is installed, `embit` can use the ctypes backend.
If no compatible system library is available, `embit` automatically falls back to the
pure Python implementation.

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

## Development

### Environment

From the repository root, create a virtual environment if one does not already
exist. To use Python 3.10, first follow the pinning instructions above:

```sh
uv python pin 3.10
```

Create an environment (if one does not already exist):

```sh
uv venv
```

Activate it:

```sh
source .venv/bin/activate
```

Install dependencies:

```sh
uv pip install --require-hashes -r constraints-dev.txt
```

Install `embit` (it is also needed for testing):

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

```
123 passed, 17 skipped
```

#### Build custom MicroPython needed for testing (MicroPython 1.12 variants):

From the repository root, run:

```sh
bash hardening-notes/scratch/s8/build_mp112.sh
```

**Need Nix??**

This takes about three minutes on a typical machine, needs network access to
clone/update the pinned f469-disco and MicroPython repositories, and requires
the host C build tools and `make`. It produces `mpy-cross` plus four Unix
binaries in `hardening-notes/embit-hardening/mp112/bin/`: the f469-disco
simulator and stock builds, each at the default and 32 KB MicroPython stack
limits. The script applies the local Unix-port patch described in
[`patches/README.md`](./hardening-notes/scratch/s8/patches/README.md); these
are host-side test builds, not firmware builds. The patch removes the Unix
port's LVGL roots, so this configuration does not test the display usermod.

#### Run the tests with MicroPython (requires the custom MicroPython build described above):

```sh
ROOT=$PWD
```

```sh
MP="$ROOT/hardening-notes/embit-hardening/mp112/bin/micropython"
```

```sh
(cd "$ROOT/tests" && MICROPYPATH="$ROOT/src:$ROOT/tests" "$MP" ./run_tests.py)
```

```
Ran 119 tests
```

For a diagnostic run that continues after individual test failures and prints
per-test results, use [`mp_suite.py`](./hardening-notes/scratch/s8/mp_suite.py)
instead:

```sh
(cd "$ROOT/tests" && MICROPYPATH="$ROOT/src:$ROOT/tests" \
  "$MP" "$ROOT/hardening-notes/scratch/s8/mp_suite.py")
```

```
SUMMARY {'skip': 0, 'ok': 119, 'ERROR': 0, 'FAIL': 0}
```

---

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

---

Bitcoin PSBT fee calculation and signing verify previous-transaction proofs by
default. Witness-only PSBTs need complete previous transactions before offline
fee approval, unless every input is Taproot and no signature uses ANYONECANPAY.
See [Signing is not fee approval](./docs/api/psbt.md) for the security
model, streaming workflow, and explicitly unchecked compatibility option.
