#!/usr/bin/env bash
#
# Run: bash hardening-notes/scratch/s8/mpy_check.sh
fails=0; n=0
for f in $(git ls-files 'src/embit/*.py' ':!src/embit/util/*'); do
  n=$((n+1))
  # -o keeps the .mpy files out of src/ (in the git-ignored mpy-out)
  hardening-notes/embit-hardening/mp112/bin/mpy-cross -o hardening-notes/embit-hardening/mpy-out/x.mpy "$f" || fails=$((fails+1))
done
echo "$fails failures in $n files"
