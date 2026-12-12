# Building `bitcoind` for the integration tests

`tests/integration/run_tests.py` starts two regtest nodes: Bitcoin Core for
`tests/test_psbt.py` and Elements for `tests/test_pset.py` (see
[dep_elementsd.md](./dep_elementsd.md)). It starts `bitcoind` from `PATH`
(`Bitcoind.binary` in `tests/integration/util/bitcoin.py`) and fails without
it. CI does not run these tests.

The test needs a legacy (Berkeley DB) wallet, which only the v29 series can
still create (see [Why v29.5](#why-v295) section), so this one is built from
source, not downloaded:

```sh
bash hardening-notes/dep_build_bitcoind.sh
```

It builds in 15-30 minutes the first time and installs into
`hardening-notes/embit-hardening/bitcoind/` (git-ignored):

- `bin/` (`bitcoind`, `bitcoin-cli`),
- `build-<tag>/`,
- `src-<tag>/` (source and its `depends/` output).

## Pinned version

| Item            | Value                                                                      |
| --------------- | -------------------------------------------------------------------------- |
| Release         | Bitcoin Core `v29.5`                                                       |
| Commit          | `16ca532c8212d691daed14940da0f71f84f7b3fc`                                 |
| Pinned from     | `git ls-remote --tags https://github.com/bitcoin/bitcoin.git` (`v29.5^{}`) |
| Wallet backends | SQLite (descriptor wallets) and Berkeley DB 4.8.30 (legacy wallets)        |
| Libraries       | Bitcoin Core's `depends/` system at the same commit                        |

`v29.5` was the newest v29 release on the pinning date (see [Why v29.5](#why-v295) section).

## Verification

The script refuses to build if the clone is not at the pinned commit. The
commit is also in the script (`BITCOIN_SHA`): update both when you change the
version.

To check who signed the release, verify the tag's GPG signature
(`git -C <src> tag -v v29.5`) against Bitcoin Core's release signing keys. The
script does not do this, and these notes don't name the keys: take them from the
Bitcoin Core project, not from the repository or release page being checked.

## Code signing

macOS on Apple Silicon kills an unsigned arm64 executable at launch, without a
message: `bitcoind -version | head -1` prints nothing, and `run_tests.py` stops
with exit code 137. The linker signs a local build ad hoc, so `bitcoind` and
`bitcoin-cli` normally need nothing. `dep_build_bitcoind.sh` still verifies both
after copying them to `bin/` and signs them ad hoc if the check fails. To check
or redo it by hand, from the repository root:

```sh
B=hardening-notes/embit-hardening/bitcoind/bin
```

```sh
codesign --verify --verbose "$B/bitcoind" || codesign --force --sign - "$B/"*
```

```sh
"$B/bitcoind" -version | head -1
```

An ad hoc signature names no developer and proves nothing about where the file
came from; the pinned commit does that. It changes only these files, not
Gatekeeper or any system setting. Sign again after copying new binaries.

## Putting it on `PATH`

```sh
export PATH="$PWD/hardening-notes/embit-hardening/bitcoind/bin:$PATH"
```

```sh
command -v bitcoind
```

`PATH` lasts only for the current shell: export it again in every new terminal,
or the runner fails with `bitcoind: command not found` (exit code 127). The
runner also needs `elementsd` on `PATH`; for both daemons and the test command
see "Running all integration tests" in [dep_elementsd.md](./dep_elementsd.md).

## Why v29.5

The test creates a watch-only wallet and imports its keys with `importmulti`
(`tests/integration/tests/test_psbt.py`, `sign_with_descriptor`). `importmulti`
works only on legacy wallets, and Bitcoin Core has been removing those:

| Release | Change that matters here                                                                                                                                                           | Source                                                           |
| ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| v23.0   | Descriptor wallets became the default. `createwallet` makes a legacy wallet only with `descriptors=false`.                                                                         | `doc/release-notes/release-notes-23.0.md`                        |
| v26.0   | `createwallet` with `descriptors=false` also needs `bitcoind -deprecatedrpc=create_bdb`.                                                                                           | `release-notes-26.0.md` (#28597)                                 |
| v29.0   | The build system moved from Autotools to CMake (3.22 or later).                                                                                                                    | `release-notes-29.0.md`                                          |
| v30.0   | BDB legacy wallets can no longer be created or loaded. `importmulti` and the other legacy-only RPCs are removed, and so is `include_watchonly` (`includeWatching`) from every RPC. | `release-notes-30.0.md` (#32944, #28710, #32438, #31250, #32618) |

v29 is therefore the last series that can run the test's `importmulti` flow,
and the first that builds with CMake, which this script requires. v29.5 was
the newest v29 release on the pinning date.

## Why the `depends` system and not Homebrew

Bitcoin Core v29.5's `doc/build-osx.md` installs `berkeley-db@4` from Homebrew
for legacy wallets. On Dec 2026 Homebrew no longer had that formula
(`brew info berkeley-db@4`: "No available formula", suggesting `berkeley-db@5`).
BDB 5 is not the 4.8 the build expects (`WARN_INCOMPATIBLE_BDB`), and the v29.5
`FindBerkeleyDB` module asks Homebrew only for `berkeley-db@4`.

So the script runs `make -C depends` in the source tree. It builds BDB 4.8.30
from `https://download.oracle.com/berkeley-db/db-4.8.30.NC.tar.gz`, checked
against SHA256
`12edc0df75bf9abd7f82f821795bcee50f42cb2e5f76a6a281b85732798364ef`
(`depends/packages/bdb.mk`). That recipe also patches BDB for modern clang
(`clang_cxx_11.patch`, `-Wno-error=implicit-function-declaration`,
`-Wno-error=implicit-int`). Boost, libevent and SQLite come from `depends` as
well, so the only Homebrew package needed is `cmake`; `make`, `curl` and
`patch` come with the macOS command line tools.

## Build configuration

`depends`: `NO_QT=1 NO_QR=1 NO_ZMQ=1 NO_USDT=1` (and `NO_BDB=1` when
`LEGACY_WALLET=0`).

CMake, using the toolchain file `depends` writes:

| Option                                                                                                        | Value                               | Why                                                         |
| ------------------------------------------------------------------------------------------------------------- | ----------------------------------- | ----------------------------------------------------------- |
| `CMAKE_BUILD_TYPE`                                                                                            | `Release`                           | Bitcoin Core builds `Release` with `-O2`, not CMake's `-O3` |
| `BUILD_DAEMON`, `BUILD_CLI`                                                                                   | `ON`                                | the tests need `bitcoind`; `bitcoin-cli` helps debugging    |
| `BUILD_GUI`, `BUILD_TESTS`, `BUILD_BENCH`, `BUILD_FUZZ_BINARY`, `BUILD_TX`, `BUILD_UTIL`, `BUILD_WALLET_TOOL` | `OFF`                               | not needed                                                  |
| `ENABLE_WALLET`, `WITH_SQLITE`                                                                                | `ON`                                | the tests use wallet RPCs                                   |
| `WITH_BDB`                                                                                                    | `ON` (`OFF` with `LEGACY_WALLET=0`) | legacy wallets for `importmulti`                            |
| `WITH_ZMQ`, `WITH_MULTIPROCESS`                                                                               | `OFF`                               | not needed                                                  |

Only the `bitcoind` and `bitcoin-cli` targets are built.

## Environment variables

| Variable        | Default     | Use                                                              |
| --------------- | ----------- | ---------------------------------------------------------------- |
| `BITCOIN_TAG`   | `v29.5`     | release to build; v29 or later                                   |
| `BITCOIN_SHA`   | `16ca532c…` | commit that tag must resolve to; set together with `BITCOIN_TAG` |
| `LEGACY_WALLET` | `1`         | `0` skips BDB; required from v30                                 |

## Changes made to the integration tests for this build

The integration tests were last run against a much older Bitcoin Core. On
v29.5 they needed these changes in `tests/integration`:

| Change                                                                                            | Where                                                          | Why                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read RPC replies with `.get("error")` / `.get("result")`                                          | `util/rpc.py`, `BitcoinRPC.__getattr__`                        | The client sends `"jsonrpc": "2.0"`. Since v28.0 (#27101) Core then answers in strict JSON-RPC 2.0: a success has no `error` key, which raised `KeyError: 'error'`.                                                  |
| Start the daemon with `stdout=subprocess.DEVNULL`                                                 | `util/bitcoin.py`, `Bitcoind.start` (also used by `Elementsd`) | Without `-daemon`, `bitcoind` also logs to stdout. Nothing read the `PIPE`, so after about 64 KB of log `bitcoind` blocked mid-RPC and `generatetoaddress` hung. The log stays in `chain/bitcoin/regtest/debug.log`. |
| `stop()` returns if the daemon never started or already exited                                    | `util/bitcoin.py`, `Bitcoind.stop`                             | `run_tests.py` stops both daemons in `finally`; an `AttributeError` or `ProcessLookupError` for that daemon hid the real error.                                                                                      |
| `start()` waits for RPC (`wait_for_rpc()`, up to `startup_timeout`, 60 s) instead of sleeping 1 s | `util/bitcoin.py`, `Bitcoind.start`                            | A slow first launch, still not listening after 1 s, failed with `Connection refused` on port 18778 and left an empty datadir. It also reports a daemon that exits at launch, with its exit code.                     |
| Add `-deprecatedrpc=create_bdb`                                                                   | `util/bitcoin.py`, `Bitcoind.cmd`                              | v26 to v29 create legacy wallets only with this flag.                                                                                                                                                                |
| `rpc.createwallet(wname, True, True, "", False, False)`                                           | `tests/test_psbt.py`, `sign_with_descriptor`                   | Arguments: disable private keys, blank, no passphrase, no avoid-reuse, `descriptors=False`. The default descriptor wallet rejects `importmulti` ("Only legacy wallets are supported by this command").               |

`elementsd` must also be on `PATH`: `run_tests.py` starts it for `test_pset.py`.
This script does not build Elements; see [dep_elementsd.md](./dep_elementsd.md).

To use v30 or later instead (`LEGACY_WALLET=0`), replace `importmulti` with
`importdescriptors` (same `desc`, `internal`, `timestamp` and `range` fields,
without `watchonly`), remove `includeWatching` from `walletcreatefundedpsbt`,
and drop `-deprecatedrpc=create_bdb` and `descriptors=False`.
