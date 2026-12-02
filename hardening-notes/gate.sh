#!/usr/bin/env bash
# Pre-commit gate: black, MicroPython 1.12's mpy-cross on the changed src files that
# f469-disco freezes (not embit/util), pytest on 3.10, 3.13 and 3.15, and embit's
# MicroPython tests on MicroPython 1.12 (f469-disco's unix build, S8; build it with
# hardening-notes/scratch/s8/build_mp112.sh).
# All three pytest runs use the hardening-notes/embit-hardening venvs (installed as CI does;
# hardening-notes/README.md, "Environment"), black 26.3.1 from the 3.15 one (the
# repo's 3.13 .venv black warns about py314 targets). Run: bash hardening-notes/gate.sh
set -u
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 1
H=$PWD/hardening-notes/embit-hardening
rc=0
$H/py315/bin/black --check -q src tests || { echo "BLACK FAILED"; rc=1; }
for f in $(git diff --cached --name-only --diff-filter=AM -- 'src/*.py' ':!src/embit/util/*') $(git diff --name-only --diff-filter=AM -- 'src/*.py' ':!src/embit/util/*'); do
  $H/mp112/bin/mpy-cross -o $H/mpy-out/x.mpy "$f" || { echo "MPY-CROSS FAILED: $f"; rc=1; }
done
IGNORE=""
if ! git ls-files --error-unmatch tests/tests/test_fuzz.py >/dev/null 2>&1; then
  IGNORE="--ignore=tests/tests/test_fuzz.py"
fi
(cd tests && MICROPYPATH=$PWD/../src:$PWD $H/mp112/bin/micropython ./run_tests.py > $H/gatemp.log 2>&1; echo $? > $H/gatemp.rc) &
for v in 310 313 315; do
  (COVERAGE_FILE=$H/.cov$v $H/py$v/bin/python -m pytest -q -p no:cacheprovider --cov-report= $IGNORE > $H/gate$v.log 2>&1; echo $? > $H/gate$v.rc) &
done
wait
for v in 310 313 315; do
  echo "py$v: $(tail -1 $H/gate$v.log)"
  [ "$(cat $H/gate$v.rc)" = "0" ] || { rc=1; grep -E "^(FAILED|ERROR)" $H/gate$v.log | head -20; }
done
echo "micropython 1.12: $(tail -1 $H/gatemp.log)"
[ "$(cat $H/gatemp.rc)" = "0" ] || { rc=1; grep -B2 -A8 " FAIL$" $H/gatemp.log | head -20; }
[ $rc = 0 ] && echo "GATE OK" || echo "GATE FAILED"
exit $rc
