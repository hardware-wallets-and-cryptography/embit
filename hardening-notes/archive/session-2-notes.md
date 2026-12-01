# Session 2 notes (2026-11-25)

Previous handoff: ../../9ffcf950-be76-4931-a901-f4f246018cb2/files/handoff.md

## Commits this session

- 8ea3f86 descriptor: limit multi() to 20 keys and multi_a() to 999 -> test_regressions::test_multisig_key_limits
- acd59af descriptor: type-check miniscript in Taproot leaves (review find) -> test_regressions::test_taproot_leaves_are_type_checked
- 604fe75 descriptor: require equal multipath lengths in tr() (BIP389) -> test_regressions::test_taproot_multipath_lengths

## Deviations / decisions found (for report)

- wsh() multipath check is stricter than BIP389: rejects a key without multipath next to a multipath key
  (`wsh(multi(1,02K,xpub/<0;1>/*))`). Core/BIP389 accept. Left unchanged (valid-input behaviour).
- No miniscript sanity checks (non-malleability, timelock mixing, duplicate keys, resource limits) in
  either context; Core rejects insane miniscript (descriptor.cpp IsSane). embit only type-checks.
- sh(multi(...)) with > 15 compressed keys (redeem script > 520 bytes) parses; Core rejects
  "P2SH script is too large". Output is unspendable.
- Stash `stash@{0}: Hardening` (18:21 today) is a user backup of HARDENING_PROMPT.md + test_fuzz.py; leave it.
- 898be77 psbt, psbtview: don't allocate for PSBTv2 counts before reading scopes -> test_parsing::test_v2_counts_are_not_trusted
  (differential: 29 fixtures + 6000 mutants identical vs HEAD worktree /tmp/embit-head)
- 231b954 descriptor: apply fixed derivation paths in scripts and addresses -> test_regressions::test_fixed_derivation_is_applied (ranged descriptors unchanged: test_descriptors pins root-key template scripts -> Decision needed)
- DECISION (not changed): BIP380 checksum is ignored by Descriptor.from_string. Enforcing it breaks existing
  tests test_descriptor::test_descriptor_from_string_validation and ::test_miniscript_compat, which parse
  "descriptors created by other implementations" with 5 stale checksums (same #deguz53x for ', h and H forms)
  and a 7-char "#cwycq5x". embit.descriptor.checksum.checksum() exists (0.37 s/MB). Options: enforce (update
  fixtures), enforce only on a strict flag, keep ignoring. Recommend enforce (signer: corruption detection).
- DECISION (not changed): uppercase H hardened marker accepted deliberately (aaa2ac7 "allow use of H and '"),
  BIP380 lists [deadbeef/0H/0H/0H] as invalid.
- 612e34d bip32, descriptor: accept only decimal digits in derivation indexes -> test_regressions::test_derivation_indexes_are_decimal
- bb0e04b descriptor: reject uncompressed keys in segwit descriptors -> test_regressions::test_segwit_keys_are_compressed
- c7ba0c9 descriptor: limit sh() scripts to 520 bytes and wsh() to 3600 -> test_regressions::test_script_size_limits
- 484cfaf psbt: read the global unsigned transaction without witnesses -> test_psbt_versions::test_global_tx_is_read_without_witnesses
  (first committed as 6dc34c9 with a stale message because msg-write and commit ran as parallel tool calls; amended. Never parallelize them.)

## Paused here (2026-11-25 19:40) for a higher-priority user task. Resume with:
- T6 vectors: sources downloaded to /tmp/embit-vectors/dl (bips@9f3d3bc6, python-mnemonic@b57a5ad7, python-shamir-mnemonic@4c63da0a; sha256 printed in session log).
  Not yet copied into tests/tests/data/vectors/ nor tests written. Eval scripts: /tmp/embit-vectors/{descvec,desceval,psbtvec}.py
  Descriptor vectors: 131 pass / 37 fail; remaining fails = unsupported pk()/multi()/combo()/raw()/addr()/rawtr()/musig() top level,
  hardened derivation after xpub (embit forbids), uppercase H (deliberate), wsh/sh multipath strictness (test_descriptors pins it).
  PSBT vectors: remaining 9 = BIP370 required-locktime range checks (3), BIP371 tap sig/control-block lengths (6). Next fixes.
  BIP39 english 24/24 already present; BIP32 all 48 xkeys present; SLIP39 5 of 45 missing; BIP173/350 bech32 strings partly missing; BIP340/341 not checked yet.
- Then: many-keys M5 bound, T2 harness commit, NFKD pin test, T4 ruff, T5 mypy, T7 backend CI, T8 coverage, T9 mpy CI, T10 docs, T11 final.
