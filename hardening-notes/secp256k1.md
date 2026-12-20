# libsecp256k1 for the ctypes backend

Build the library so the ctypes backend runs, not the pure-Python fallback. The
backend parity tests and the Schnorr/ECDSA vectors need it.

```sh
git submodule update --init secp256k1/libsecp256k1   # pinned to v0.8.0
make -C secp256k1                                    # needs make and a C compiler
# writes secp256k1/build/libsecp256k1_<os>_<arch>.{dylib,so}
```

Check which backend loads (should print `embit.util.ctypes_secp256k1`):

```sh
.venv/bin/python -c "from embit.util import secp256k1 as s; print(s.schnorrsig_sign.__module__)"
```

Run the tests with the library required, so a load failure fails instead of skipping:

```sh
EMBIT_REQUIRE_BACKEND=1 .venv/bin/python -m pytest tests/tests --no-cov
```

Pure-Python run: `make -C secp256k1 clean`, or move `secp256k1/build` away.
Run the suite both ways; both must pass.

Note: libsecp256k1 v0.8.0 signs with NULL aux as zero aux (a precomputed
`TaggedHash("BIP0340/aux", 0x00..00)` mask), so `py_secp256k1.schnorrsig_sign`
uses 32 zero bytes when `extra_data` is None.
