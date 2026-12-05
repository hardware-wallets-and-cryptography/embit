# Citation and vector sources

Verbatim copies of the upstream files that the hardening commits cite and that
the scratch scripts read, each at a pinned commit. Every file keeps the license
of its upstream repository. Check them with:

```sh
cd hardening-notes/sources && shasum -a 256 -c SHA256SUMS
```

```sh
# 42 lines, all OK
```

The tests don't read these copies: they use the files stored under
`tests/tests/data/vectors/` (see its `README.md`).

The scratch scripts expect this folder at `hardening-notes/embit-vectors/dl`
(`cp -R hardening-notes/sources hardening-notes/embit-vectors/dl`).

| Local file                                                                                                  | Upstream                                                                                                                                                             |
| ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bitcoin-bips/bip-0NNN.mediawiki` (BIP32, 39, 146, 173, 174, 340, 341, 350, 370, 371, 380 to 387, 389, 390) | `https://raw.githubusercontent.com/bitcoin/bips/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/bip-0NNN.mediawiki`                                                         |
| `bitcoin-bips/bip-0340-test-vectors.csv`                                                                    | same commit, `bip-0340/test-vectors.csv`                                                                                                                             |
| `bitcoin-bips/bip-0341-wallet-test-vectors.json`                                                            | same commit, `bip-0341/wallet-test-vectors.json`                                                                                                                     |
| `bitcoin-core/consensus.h`                                                                                  | `https://raw.githubusercontent.com/bitcoin/bitcoin/4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa/src/consensus/consensus.h`                                               |
| `bitcoin-core/descriptor.cpp`                                                                               | same commit, `src/script/descriptor.cpp`                                                                                                                             |
| `bitcoin-core/interpreter.cpp`, `interpreter.h`                                                             | same commit, `src/script/interpreter.cpp`, `src/script/interpreter.h`                                                                                                |
| `bitcoin-core/key_io.cpp`                                                                                   | same commit, `src/key_io.cpp`                                                                                                                                        |
| `bitcoin-core/miniscript.h`                                                                                 | same commit, `src/script/miniscript.h`                                                                                                                               |
| `bitcoin-core/policy.h`                                                                                     | same commit, `src/policy/policy.h`                                                                                                                                   |
| `bitcoin-core/psbt.cpp`, `psbt.h`                                                                           | same commit, `src/psbt.cpp`, `src/psbt.h`                                                                                                                            |
| `bitcoin-core/script.h`                                                                                     | same commit, `src/script/script.h`                                                                                                                                   |
| `bitcoin-core/serialize.h`                                                                                  | same commit, `src/serialize.h`                                                                                                                                       |
| `bitcoin-core/sighash.json`, `tx_valid.json`                                                                | same commit, `src/test/data/sighash.json`, `src/test/data/tx_valid.json`                                                                                             |
| `bitcoin-core/transaction.h`                                                                                | same commit, `src/primitives/transaction.h`                                                                                                                          |
| `bitcoin-core/tx_verify.cpp`                                                                                | same commit, `src/consensus/tx_verify.cpp`                                                                                                                           |
| `elements/transaction.h`, `txwitness.h`                                                                     | `https://raw.githubusercontent.com/ElementsProject/elements/3c40bb994720616841715448cb9957ada984c556/src/primitives/transaction.h`, `.../src/primitives/txwitness.h` |
| `python-mnemonic/vectors.json`                                                                              | `https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json`                                                     |
| `python-mnemonic/mnemonic.py`                                                                               | same commit, `src/mnemonic/mnemonic.py` (`to_seed()` normalizes to NFKD; cited by S6's BIP39 pin test)                                                               |
| `python-shamir-mnemonic/vectors.json`                                                                       | `https://raw.githubusercontent.com/trezor/python-shamir-mnemonic/4c63da0a50696e58b48f300737c4b540928d134c/vectors.json`                                              |
| `satoshilabs-slips/slip-0039.md`                                                                            | `https://raw.githubusercontent.com/satoshilabs/slips/dea491772f32b78a75c1190f2102037f1964fa81/slip-0039.md`                                                          |

`libsecp256k1` is cited from the repository's own submodule at `d9560e0`
(`secp256k1/secp256k1-zkp/src/eckey_impl.h`, `src/field_5x52_impl.h`; FIXME: S6:
`include/secp256k1_ecdh.h`, `src/modules/ecdh/main_impl.h`).

`MaxScriptSize()` for Tapscript, computed from `policy.h`, `script.h`,
`consensus.h`, `interpreter.h` and `serialize.h`: `TX_BODY_LEEWAY_WEIGHT` =
(8 + 1 + 41 + 1 + 43) × 4 + 2 = 378; `MAX_TAPSCRIPT_SAT_SIZE` = 3 + 66 × 1000 +
3 + 4129 = 70135; 400000 − 378 − 70135 = 329487, minus its 5-byte CompactSize
= 329482 (`MAX_TAPSCRIPT_SIZE`).
