#!/usr/bin/env bash
# Pre-commit gate: black, mpy-cross on changed src files, pytest on 3.10, 3.13 and 3.15.
# All three pytest runs use the hardening-notes/embit-hardening venvs (installed as CI does;
# hardening-notes/README.md, "Environment"), black 26.3.1 from the 3.15 one (the
# repo's 3.13 .venv black warns about py314 targets). Run: bash hardening-notes/gate.sh
set -u
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 1
H=$PWD/hardening-notes/embit-hardening
rc=0
$H/py315/bin/black --check -q src tests || { echo "BLACK FAILED"; rc=1; }
for f in $(git diff --cached --name-only --diff-filter=AM -- 'src/*.py') $(git diff --name-only --diff-filter=AM -- 'src/*.py'); do
  $H/tools/bin/mpy-cross -o $H/mpy-out/x.mpy "$f" || { echo "MPY-CROSS FAILED: $f"; rc=1; }
done
IGNORE=""
if ! git ls-files --error-unmatch tests/tests/test_fuzz.py >/dev/null 2>&1; then
  IGNORE="--ignore=tests/tests/test_fuzz.py"
fi
for v in 310 313 315; do
  (COVERAGE_FILE=$H/.cov$v $H/py$v/bin/python -m pytest -q -p no:cacheprovider --cov-report= $IGNORE > $H/gate$v.log 2>&1; echo $? > $H/gate$v.rc) &
done
wait
for v in 310 313 315; do
  echo "py$v: $(tail -1 $H/gate$v.log)"
  [ "$(cat $H/gate$v.rc)" = "0" ] || { rc=1; grep -E "^(FAILED|ERROR)" $H/gate$v.log | head -20; }
done
[ $rc = 0 ] && echo "GATE OK" || echo "GATE FAILED"
exit $rc
