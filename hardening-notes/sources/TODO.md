Seven `test_vectors_*.py` files exist on `hardening/hardening-robustness-new`, matching the "Used by" column exactly.

This branche also holds a 20-file `data/vectors/` folder.

The current branch `hardening--base-pin` has neither the files nor the vectors, apart from what I added today.

**Decisions for you**

- **Bring the tests in:** do you want me to bring the 7 test files over from `hardening/hardening-robustness-new`? That would resolve items 1–6 and 7 together.

**Pending**

| #   | Item                                                                                                                                                                              | Status                                                    |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| 1   | The 7 `test_vectors_*.py` files are not on `hardening--base-pin` (`bech32`, `descriptor`, `psbt`, `schnorr`, `slip39`, `taproot`, `transaction`).                                 | Open. They're on the two branches above.                  |
| 2   | `hardening-notes/scratch/highs.py:6` imports `tests.test_vectors_transaction` and fails on import.                                                                                | Open. Fixed by item 1.                                    |
| 3   | The "Used by" column and the "CPython only" paragraph in the tests README name files missing on this branch.                                                                      | Open. The text is correct, and item 1 makes it true here. |
| 4   | The sources README says "The tests don't read these copies: they use the files stored under `tests/tests/data/vectors/`". That's wrong on this branch because nothing reads them. | Open. Fixed by item 1.                                    |
| 5   | `hardening-notes/README.md` lines 64, 258, 373 and 380 name the missing tests.                                                                                                    | Open. Fixed by item 1.                                    |
| 6   | `HARDENING_PROMPT.md` lines 117 and 306 claim the vectors are tested.                                                                                                             | Open. Fixed by item 1.                                    |
| 7   | The 17 `bitcoin-bips` files I copied into `tests/tests/data/vectors/` may duplicate what the other branches already have.                                                         | Needs a check: compare hashes before any merge.           |
