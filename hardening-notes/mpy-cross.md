# MicroPython syntax check with `mpy-cross` (M11)

Check that every module compiles for MicroPython with `mpy-cross`, metric M11 in
[HARDENING_PROMPT.md](HARDENING_PROMPT.md). This section used to be a local,
uncommitted part of the repository's `README.md`.

Since S8 the compiler is the one f469-disco freezes embit with: MicroPython 1.12,
`hardware-wallets-and-cryptography/micropython` at `6bdf1b6`, the submodule that
f469-disco pins. It can't parse variable annotations (`x: T = v`, `self.x: T = v`,
`NAME: T`), which 1.13 added, or f-strings (1.17); write variable types as
`# type:` comments. Build it, with the MicroPython 1.12 interpreters, into the
git-ignored `hardening-notes/embit-hardening/mp112` (about 3 minutes):

```sh
bash hardening-notes/scratch/s8/build_mp112.sh
```

Compile what f469-disco freezes, `src` without `embit/util` (CPython backends;
`ctypes_secp256k1.py` uses f-strings); it should report 0 failures. `-o` keeps the
`.mpy` files out of `src/` (in the git-ignored `mpy-out`). This checks syntax only, not how the code runs on
MicroPython (`scratch/s8/percommit.sh` runs the tests on 1.12 too):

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

Sessions 1 to 7 used `mpy-cross` 1.29.0 from PyPI on every file in `src`
(`mpy-cross==1.29.0.post2`, macOS wheel sha256
`bc050b78286ad81827b97e0081ca3b28159a3abfc417d2d6171a242e7ef34374`, manylinux1_x86_64
`026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`). It accepts
annotations that 1.12 rejects, which is how 57 of them in 7 modules reached the
typing commits; S8 rewrote them as type comments.
