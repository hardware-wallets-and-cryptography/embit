#!/usr/bin/env bash
# S8: at every commit of a range, embit's MicroPython tests on MicroPython 1.12
# (tests/run_tests.py on mp112/bin/micropython, f469-disco's unix build),
# pytest on the repo .venv, and the 1.12 mpy-cross on the modules f469-disco
# freezes (src without embit/util). WORKERS worktrees run in parallel.
#
#   bash hardening-notes/scratch/s8/percommit.sh master..HEAD [WORKERS]
#
# Results: hardening-notes/embit-hardening/s8/percommit/results.txt, one line
# per commit ("<index> <hash> mp=<rc> py=<rc> mpyfail=<n>"), and a log of each
# run next to it. About 2 minutes per commit and worker. The worktrees
# (embit-hardening/s8/wt<N>) are removed at the end.
set -u
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 1
RANGE=${1:?range, e.g. master..HEAD}; N=${2:-6}
R=$PWD; H=$R/hardening-notes/embit-hardening; O=$H/s8/percommit
MP=$H/mp112/bin/micropython; MC=$H/mp112/bin/mpy-cross; PY=$R/.venv/bin/python
mkdir -p "$O"; : > "$O/results.txt"
git rev-list --reverse "$RANGE" > "$O/commits.txt"
worker() {
  local id=$1 W=$H/s8/wt$1 i=0 c
  while read -r c; do
    if [ $((i % N)) -eq "$id" ]; then
      git -C "$W" checkout -q --detach "$c"
      (cd "$W/tests" && MICROPYPATH=$W/src:$W/tests timeout 900 "$MP" ./run_tests.py > "$O/$c.mp.log" 2>&1)
      local mrc=$?
      (cd "$W" && PYTHONPATH=src timeout 900 "$PY" -m pytest -q -p no:cacheprovider --no-cov > "$O/$c.py.log" 2>&1)
      local prc=$?
      local bad
      bad=$(cd "$W/src" && find . -name '*.py' -not -path './embit/util/*' | while read -r f; do "$MC" -o /dev/null "$f" > /dev/null 2>&1 || echo "$f"; done | wc -l | tr -d ' ')
      echo "$i $c mp=$mrc py=$prc mpyfail=$bad" >> "$O/results.txt"
    fi
    i=$((i + 1))
  done < "$O/commits.txt"
}
for id in $(seq 0 $((N - 1))); do
  [ -d "$H/s8/wt$id" ] || git worktree add -q --detach "$H/s8/wt$id" HEAD
done
for id in $(seq 0 $((N - 1))); do worker "$id" & done
wait
for id in $(seq 0 $((N - 1))); do git worktree remove --force "$H/s8/wt$id"; done
git worktree prune
sort -n "$O/results.txt" -o "$O/results.txt"
echo "$(wc -l < "$O/results.txt") commits; not passing:"
grep -v "mp=0 py=0 mpyfail=0" "$O/results.txt" || echo "none"
