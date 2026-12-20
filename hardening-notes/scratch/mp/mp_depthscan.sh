#!/usr/bin/env bash
#
# The largest n an op of mp_depth_ops.py survives: n = START, START+1, ...
# each in its own process with a 60 s timeout, until "recursion" or a timeout.
#
#   bash hardening-notes/scratch/mp/mp_depthscan.sh <micropython> <tree>/src "<op>" [START]
#
# Use mp112/bin/micropython (80 KB stack) and micropython-32k (32 KB).

set -u
MP=$1; SRC=$2; OP=$3; n=${4:-1}; best=0
OPS=$(cd "$(dirname "$0")" && pwd)/mp_depth_ops.py
while [ "$n" -le 300 ]; do
  r=$(cd /tmp && timeout 60 env MICROPYPATH="$SRC" "$MP" "$OPS" "$OP" "$n" 2>/dev/null | tail -1)
  [ -z "$r" ] && r=timeout
  if [ "$r" != ok ]; then echo "$OP: $best (n=$n -> $r)"; exit 0; fi
  best=$n; n=$((n + 1))
done
echo "$OP: >300"
