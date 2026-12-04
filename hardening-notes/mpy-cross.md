# MicroPython syntax check with `mpy-cross` (M11)

Check that every module compiles for MicroPython with `mpy-cross`, metric M11 in
[HARDENING_PROMPT.md](HARDENING_PROMPT.md). This section used to be a local,
uncommitted part of the repository's `README.md`.

```sh
bash hardening-notes/scratch/s8/build_mp112.sh
```

Compile what f469-disco freezes, `src` without `embit/util` (CPython backends;
`ctypes_secp256k1.py` uses f-strings); it should report 0 failures. `-o` keeps the
`.mpy` files out of `src/` (in the git-ignored `mpy-out`). This checks syntax only,
not how the code runs on MicroPython:

```sh
fails=0; n=0
for f in $(git ls-files 'src/embit/*.py' ':!src/embit/util/*'); do
  n=$((n+1))
  hardening-notes/embit-hardening/mp112/bin/mpy-cross -o hardening-notes/embit-hardening/mpy-out/x.mpy "$f" || fails=$((fails+1))
done
echo "$fails failures in $n files"
```

The gate (`hardening-notes/gate.sh`) runs the same compiler on the `src` files a
commit changes, and the `micropython` CI job (`badb60b`, T9) builds it from the same
commit and compiles the same files.
