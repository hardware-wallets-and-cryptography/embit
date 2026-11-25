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
| `bip-0341/wallet-test-vectors.json` | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` | `test_vectors_taproot.py` |
