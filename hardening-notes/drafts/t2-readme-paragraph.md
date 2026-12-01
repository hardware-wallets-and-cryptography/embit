
The suite includes `tests/tests/test_fuzz.py`, which mutates the test fixtures
and the official test vectors and checks that the parsers of untrusted input
raise only `EmbitError` or `ValueError`, return usable results and take less
than a second per input. It runs 3000 mutants per parser; `EMBIT_FUZZ_ITERS`
sets another number and `EMBIT_FUZZ_SEED` another deterministic run:

```sh
EMBIT_FUZZ_ITERS=200000 pytest tests/tests/test_fuzz.py
```
