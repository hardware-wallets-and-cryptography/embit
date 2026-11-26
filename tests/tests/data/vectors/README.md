# Upstream test vectors

Each file here is a verbatim copy of an upstream test vector file, pinned to a
commit, so the tests that read it never need the network. To check a copy,
compare `shasum -a 256 <file>` with the table, or download the URL again.

The tests that use these files run on CPython only: `tests/tests/__init__.py`,
which the MicroPython runner imports, does not import them.

## bitcoin-bips

<https://github.com/bitcoin/bips> at commit
`9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`. Each URL is
`https://raw.githubusercontent.com/bitcoin/bips/9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39/<file>`.

| File | SHA-256 | Used by |
|---|---|---|
| `bip-0173.mediawiki` | `b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543` | `test_vectors_bech32.py` |
| `bip-0340/test-vectors.csv` | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` | `test_vectors_schnorr.py` |
| `bip-0341/wallet-test-vectors.json` | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` | `test_vectors_taproot.py` |
| `bip-0350.mediawiki` | `63634b06aa8bae88b31929674736e74964c4598684269ac2b0b140c43a7a0dec` | `test_vectors_bech32.py` |

## bitcoin-core

<https://github.com/bitcoin/bitcoin> at commit
`4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`. Each URL is
`https://raw.githubusercontent.com/bitcoin/bitcoin/4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa/src/test/data/<file>`.

| File | SHA-256 | Used by |
|---|---|---|
| `tx_valid.json` | `0abeb1a6e4b942e4e43ef8d49b7356c1f6204bcb14163f24153f4d0ec5418011` | `test_vectors_transaction.py` |
