# MicroPython syntax check with `mpy-cross` (M11)

Check that every module compiles for MicroPython with `mpy-cross`, metric M11 in
[HARDENING_PROMPT_CONTINUE.md](HARDENING_PROMPT_CONTINUE.md) (section 4).

```sh
bash hardening-notes/scratch/mp/build_mp112.sh
```

Compile what f469-disco freezes, `src` without `embit/util` (CPython backends;
`ctypes_secp256k1.py` uses f-strings); it should report 0 failures. This checks
syntax only, not how the code runs on MicroPython:

```sh
bash hardening-notes/scratch/mp/mpy_check.sh
```

The gate (`hardening-notes/gate.sh`) runs the same compiler on the `src` files
a commit changes, and the `micropython` CI job (T9) builds it from the same
commit and compiles the same files.
