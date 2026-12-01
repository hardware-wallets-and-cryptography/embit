# MicroPython syntax check with `mpy-cross` (M11)

Check that every module compiles for MicroPython with `mpy-cross`, metric M11 in
[HARDENING_PROMPT.md](HARDENING_PROMPT.md). This section used to be a local,
uncommitted part of the repository's `README.md`.

Install `mpy-cross` into the virtual environment. The hash is the sha256 of its
macOS wheel on PyPI; a wheel with other content fails with "Hash mismatch":

```sh
printf 'mpy-cross==1.29.0.post2 --hash=sha256:bc050b78286ad81827b97e0081ca3b28159a3abfc417d2d6171a242e7ef34374\n' > /tmp/mpy-cross.txt
uv pip install --require-hashes -r /tmp/mpy-cross.txt
mpy-cross --version
```

Compile every module; it should report 0 failures. `-o` keeps the `.mpy` files
out of `src/`. This checks syntax only, not how the code runs on MicroPython:

```sh
fails=0; n=0
for f in $(git ls-files 'src/embit/*.py'); do
  n=$((n+1))
  mpy-cross -o /tmp/embit.mpy "$f" || fails=$((fails+1))
done
echo "$fails failures in $n files"
```

The gate (`hardening-notes/gate.sh`) runs the same compiler from
`hardening-notes/embit-hardening/tools` on the `src` files a commit changes. For the CI step
(T9), pin the Linux wheel instead: `mpy-cross==1.29.0.post2`, manylinux1_x86_64
sha256 `026f088706e7a4b19817ede9c22a9086e0dd837d58ec27243cd0bd742b3b6bde`. pip
takes `--hash` only in a requirements file.
