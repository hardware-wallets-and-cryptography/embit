# Citation and upstream test vectors

Verbatim copies of the upstream files that the hardening commits cite and that
the scratch scripts read, each at a pinned commit. Every file keeps the license
of its upstream repository. Check them with:

```sh
cd hardening-notes/sources && shasum -a 256 -c SHA256SUMS
```

Every line must end in `OK` (50 files). To also check against upstream and
against `tests/tests/data/vectors`, run from the repository root (needs network;
`--offline` skips the download):

```sh
hardening-notes/check_sources_and_vectors.sh
```

The tests don't read these copies: they use the files stored under
`tests/tests/data/vectors/` (see its `README.md`).

The scratch scripts expect this folder at `hardening-notes/embit-vectors/dl`.
`desceval.py` and `size_exact.py` also read `hardening-notes/embit-vectors/desc.json`,
which `tools/descvec.py` generates from the BIP files. Set up both from the
repository root (`hardening-notes/embit-vectors/` is gitignored):

```sh
mkdir -p hardening-notes/embit-vectors
cp -R hardening-notes/sources hardening-notes/embit-vectors/dl
.venv/bin/python hardening-notes/tools/descvec.py hardening-notes/embit-vectors/dl/bitcoin-bips
```

| Local file                                                                                                      | Upstream                                                                                                                                                             |
| --------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bitcoin-bips/bip-0NNN.mediawiki` (BIP32, 39, 85, 146, 173, 174, 340, 341, 350, 370, 371, 380 to 387, 389, 390) | `https://raw.githubusercontent.com/bitcoin/bips/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/bip-0NNN.mediawiki`                                                         |
| `bitcoin-bips/bip-0379.md`                                                                                      | same commit, `bip-0379.md`                                                                                                                                           |
| `bitcoin-bips/bip-0379/` (5 vector files, as in `tests/tests/data/vectors`)                                     | same commit, `bip-0379/<file>`                                                                                                                                       |
| `bitcoin-bips/bip-0340-test-vectors.csv`                                                                        | same commit, `bip-0340/test-vectors.csv`                                                                                                                             |
| `bitcoin-bips/bip-0341-wallet-test-vectors.json`                                                                | same commit, `bip-0341/wallet-test-vectors.json`                                                                                                                     |
| `bitcoin-core/consensus.h`                                                                                      | `https://raw.githubusercontent.com/bitcoin/bitcoin/4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa/src/consensus/consensus.h`                                               |
| `bitcoin-core/descriptor.cpp`                                                                                   | same commit, `src/script/descriptor.cpp`                                                                                                                             |
| `bitcoin-core/interpreter.cpp`, `interpreter.h`                                                                 | same commit, `src/script/interpreter.cpp`, `src/script/interpreter.h`                                                                                                |
| `bitcoin-core/key_io.cpp`                                                                                       | same commit, `src/key_io.cpp`                                                                                                                                        |
| `bitcoin-core/miniscript.h`                                                                                     | same commit, `src/script/miniscript.h`                                                                                                                               |
| `bitcoin-core/policy.h`                                                                                         | same commit, `src/policy/policy.h`                                                                                                                                   |
| `bitcoin-core/psbt.cpp`, `psbt.h`                                                                               | same commit, `src/psbt.cpp`, `src/psbt.h`                                                                                                                            |
| `bitcoin-core/script.h`                                                                                         | same commit, `src/script/script.h`                                                                                                                                   |
| `bitcoin-core/serialize.h`                                                                                      | same commit, `src/serialize.h`                                                                                                                                       |
| `bitcoin-core/sighash.json`, `tx_valid.json`                                                                    | same commit, `src/test/data/sighash.json`, `src/test/data/tx_valid.json`                                                                                             |
| `bitcoin-core/transaction.h`                                                                                    | same commit, `src/primitives/transaction.h`                                                                                                                          |
| `bitcoin-core/tx_verify.cpp`                                                                                    | same commit, `src/consensus/tx_verify.cpp`                                                                                                                           |
| `elements/transaction.h`, `txwitness.h`                                                                         | `https://raw.githubusercontent.com/ElementsProject/elements/3c40bb994720616841715448cb9957ada984c556/src/primitives/transaction.h`, `.../src/primitives/txwitness.h` |
| `python-mnemonic/vectors.json`                                                                                  | `https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json`                                                     |
| `python-mnemonic/mnemonic.py`                                                                                   | same commit, `src/mnemonic/mnemonic.py` (`to_seed()` normalizes to NFKD)                                                                                             |
| `python-shamir-mnemonic/vectors.json`                                                                           | `https://raw.githubusercontent.com/trezor/python-shamir-mnemonic/4c63da0a50696e58b48f300737c4b540928d134c/vectors.json`                                              |
| `satoshilabs-slips/slip-0039.md`                                                                                | `https://raw.githubusercontent.com/satoshilabs/slips/dea491772f32b78a75c1190f2102037f1964fa81/slip-0039.md`                                                          |
