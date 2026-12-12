# Installing `elementsd` for the integration tests

`tests/integration/run_tests.py` starts two regtest nodes: Bitcoin Core for
`tests/test_psbt.py` (see [dep_bitcoind.md](./dep_bitcoind.md)) and Elements for
`tests/test_pset.py`. It starts `elementsd` from `PATH` (`Elementsd.binary` in
`tests/integration/util/liquid.py`) and fails without it. CI does not run these
tests.

Elements publishes a checksummed, GPG-signed Apple Silicon build, so this one
is downloaded, not built (see Why download, not build):

```sh
bash hardening-notes/dep_install_elementsd.sh
```

It takes seconds and installs into `hardening-notes/embit-hardening/elements/`
(git-ignored):

- the tarball,
- `SHA256SUMS`,
- `SHA256SUMS.asc`,
- `elements-<version>/bin/` (`elementsd`, `elements-cli`, and others).

## Pinned version

| Item        | Value                                                                                                 |
| ----------- | ----------------------------------------------------------------------------------------------------- |
| Release     | Elements `elements-23.3.4`, published 2026-09-09                                                      |
| Commit      | `ca172806f66f03712b1050f7ee0020fd588a30bb` (`elements-23.3.4^{}`)                                     |
| File        | `elements-23.3.4-arm64-apple-darwin.tar.gz`                                                           |
| SHA256      | `087634e48dd69b5f3385d5c3749836f2eb0cb841124e99eb87b71d9a168932c0`                                    |
| Pinned from | the release's `SHA256SUMS` and `git ls-remote --tags https://github.com/ElementsProject/elements.git` |

`elements-23.3.4` was the newest non-rc Elements tag on the pinning date.

## Verification

The script checks the tarball against the release's `SHA256SUMS` and against the
SHA256 pinned above, and stops if either differs. The pinned hash matters most:
`SHA256SUMS` comes from the same release page as the tarball. The hash is also
in the script (`SHA256`): update both when you change the version. For a manual
download, check that `shasum -a 256` prints the hash above, not just `OK`.

To check who signed the release, verify `SHA256SUMS.asc` (one signature) with
`gpg --verify SHA256SUMS.asc SHA256SUMS` against the Elements release signing
key. The script does not do this, and these notes don't name the key: take it
from the Elements project, not from the release page itself.

## Code signing

Despite its name, `elements-23.3.4-arm64-apple-darwin.tar.gz` (the file without
`-unsigned`) contains binaries with no macOS code signature at all. macOS on
Apple Silicon kills an unsigned arm64 executable at launch, without a message:
`elementsd -version | head -1` prints nothing, and `run_tests.py` fails with
`Connection refused` on port 18998 because `elementsd` is already gone. No crash
report is written.

`dep_install_elementsd.sh` signs the extracted binaries ad hoc after the SHA256
check, which is what the linker does for any program built locally. To check or
redo it by hand, from the repository root:

```sh
E=hardening-notes/embit-hardening/elements/elements-23.3.4/bin
```

```sh
codesign --verify --verbose "$E/elementsd" || codesign --force --sign - "$E/"*
```

```sh
"$E/elementsd" -version | head -1
```

An ad hoc signature names no developer and proves nothing about where the file
came from; the SHA256 and GPG checks do that. It changes only these files, not
Gatekeeper or any system setting. Sign again after re-extracting the tarball.

`curl` downloads don't get the quarantine attribute; after a browser download
also run `xattr -d com.apple.quarantine` on the extracted `bin/` files.

## Putting it on `PATH`

```sh
export PATH="$PWD/hardening-notes/embit-hardening/elements/elements-23.3.4/bin:$PATH"
```

```sh
command -v elementsd
```

`PATH` lasts only for the current shell: export it again in every new terminal,
or the runner fails with `elementsd: command not found` (exit code 127). The
runner also needs `bitcoind` on `PATH`; for both daemons and the test command
see "Running all integration tests" below.

## Why download, not build

- Elements 23.x is based on Bitcoin Core 23, which builds with Autotools.
  `dep_build_bitcoind.sh` supports only CMake (Bitcoin Core v29 and later), so it
  cannot build Elements.
- `test_pset.py` needs no special build option. It creates a descriptor wallet
  (`createwallet(wname, True, True, "", False, True, False)`: disable private
  keys, blank, no passphrase, no avoid-reuse, `descriptors=True`, no
  load-on-startup) and imports keys with `importdescriptors`, so unlike the
  Bitcoin test it needs no Berkeley DB legacy wallet.

## How the tests start it

`Elementsd` reuses `Bitcoind.start()` and `stop()`, with its own command line:

| Option                                      | Why                                                    |
| ------------------------------------------- | ------------------------------------------------------ |
| `-chain=elreg`                              | Elements regtest chain                                 |
| `-datadir=tests/integration/chain/elements` | wiped on every start                                   |
| `-rpcport=18998 -port=18999`, user `liquid` | separate from `bitcoind` (18778, 18779)                |
| `-validatepegin=0`                          | no Bitcoin node to check peg-ins against               |
| `-initialfreecoins=2100000000000000`        | spendable coins in the genesis block for `get_coins()` |
| `-fallbackfee=0.000001`                     | fee estimation has no data on regtest                  |

`get_coins()` rescans, mines 10 blocks and moves half the balance to a new
address so the wallet holds confirmed coins. The daemon's log is in
`chain/elements/elreg/debug.log`; stdout is discarded (see
[dep_bitcoind.md](./dep_bitcoind.md#changes-made-to-the-integration-tests-for-this-build)).

The RPC client sends `"jsonrpc": "2.0"`. Elements 23 predates Bitcoin Core
28's strict JSON-RPC 2.0 replies, so it should answer in the 1.0 form; the
client reads both since the fix described in `dep_bitcoind.md`.

## Running all integration tests

From the repository root, with both daemons on `PATH` (see Putting it on `PATH`
here and in [dep_bitcoind.md](./dep_bitcoind.md)):

```sh
export PATH="$PWD/hardening-notes/embit-hardening/elements/elements-23.3.4/bin:$PWD/hardening-notes/embit-hardening/bitcoind/bin:$PATH"
```

```sh
(cd tests/integration && python run_tests.py)
```

## Blinding needs the secp256k1-zkp library

`test_selfblind` (`tests/test_pset.py`) blinds a PSET with embit and skips on
the pure-Python backend. To run it, load the library as described in
[Point embit at a library built in the tree](../README.md#point-embit-at-a-library-built-in-the-tree).
