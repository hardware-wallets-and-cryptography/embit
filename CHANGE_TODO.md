Before you commit and push, these are the leftovers and risks to decide on:

| #   | Item                    | Where                                                                                                                                                                                                                                                                                                           | Status now                                                                | Options                                                                    | Recommendation                                                        |
| --- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| 2   | Version number          | release / `pyproject.toml`                                                                                                                                                                                                                                                                                      | Not changed. Removing a public package is a breaking change under SemVer. | Bump the major version, or note it in the release                          | Decide before you tag. Not blocking for this commit.                  |
| 3   | secp256k1-zkp submodule | `.gitmodules`, `secp256k1/Makefile` (`LIB_DIR`), `secp256k1/README.md`, `secp256k1/config/libsecp256k1-config.h` (rangeproof and surjectionproof enabled), loader path in `src/embit/util/ctypes_secp256k1.py`, `README.md:65,191`, `docs/README.md:6`, `.github/workflows/package-content-verification.yml:49` | Still the zkp fork. It works for BTC; the extra modules are just unused.  | Move to upstream `bitcoin-core/secp256k1` at a commit you pin, or leave it | Separate commit. It changes the build and CI, and you choose the pin. |

**Already checked on the staged state:**

- Unit tests: pure Python 327 passed; with libsecp256k1 351 passed.
- Coverage 85.17% (threshold 81%).
- black, `ruff check src` and `mypy src` are clean.

Rows 1 and 3 need your decision before you push.
