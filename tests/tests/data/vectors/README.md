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
| `bip-0174.mediawiki` | `1c73b0d4afe3bf1805656968010261964a3657bf116aa371201dec6d0999047f` | `test_vectors_psbt.py` |
| `bip-0340/test-vectors.csv` | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` | `test_vectors_schnorr.py` |
| `bip-0341/wallet-test-vectors.json` | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` | `test_vectors_taproot.py` |
| `bip-0350.mediawiki` | `63634b06aa8bae88b31929674736e74964c4598684269ac2b0b140c43a7a0dec` | `test_vectors_bech32.py` |
| `bip-0370.mediawiki` | `b2b6e9099592fa04179383f9a1fd8b201fbeef4470f4c3f1c050d25589979c57` | `test_vectors_psbt.py` |
| `bip-0371.mediawiki` | `c2e8143a3c9aee0ee38d863cf40947ddf8ee67b4f40a748fb6925ccc5ad4b791` | `test_vectors_psbt.py` |

## bitcoin-core

<https://github.com/bitcoin/bitcoin> at commit
`4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa`. Each URL is
`https://raw.githubusercontent.com/bitcoin/bitcoin/4cf0f7c80cd4da7c7f79a958f7455c4bfd1f86aa/src/test/data/<file>`.

| File | SHA-256 | Used by |
|---|---|---|
| `tx_valid.json` | `0abeb1a6e4b942e4e43ef8d49b7356c1f6204bcb14163f24153f4d0ec5418011` | `test_vectors_transaction.py` |

## python-shamir-mnemonic

<https://github.com/trezor/python-shamir-mnemonic>, the SLIP-0039 reference
implementation, at commit `4c63da0a50696e58b48f300737c4b540928d134c`. Each URL
is
`https://raw.githubusercontent.com/trezor/python-shamir-mnemonic/4c63da0a50696e58b48f300737c4b540928d134c/<file>`.

| File | SHA-256 | Used by |
|---|---|---|
| `vectors.json` | `13ebecebdd869dd2bc2cdf69e7ce3a158cf106cac76c39d17682b1c6cdabbdc4` | `test_vectors_slip39.py` |
