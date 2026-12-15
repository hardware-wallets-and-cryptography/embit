#!/usr/bin/env bash
# Pre-commit gate. Interpreters: Python 3.10 and the custom MicroPython 1.12 build,
# nothing else (the user's rule, "Interpreters" in hardening-notes/README.md); it
# checks them first and refuses to run with any other.
# - black 26.3.1 and pytest from the hardening-notes/embit-hardening/py310 venv
#   (installed as CI does; README.md, "Environment");
# - MicroPython 1.12's mpy-cross on the changed src files that f469-disco freezes
#   (not embit/util);
# - embit's MicroPython tests on f469-disco's unix build of MicroPython 1.12.
# Both MicroPython binaries come from hardening-notes/scratch/s8/build_mp112.sh.
# Run: bash hardening-notes/gate.sh
set -u
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)" || exit 1
H=$PWD/hardening-notes/embit-hardening
PY=$H/py310/bin/python
MP=$H/mp112/bin/micropython
MC=$H/mp112/bin/mpy-cross
# .venv runs pre-commit, ruff, mypy and the scratch scripts
for p in "$PY" "$PWD/.venv/bin/python"; do
  v=$("$p" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
  [ "$v" = "3.10" ] || { echo "GATE FAILED: $p is not Python 3.10 (${v:-missing})"; exit 1; }
done
# commits run black in these (PRE_COMMIT_HOME=$H/pre-commit)
for c in "$H"/pre-commit/repo*/py_env-*/pyvenv.cfg; do
  [ -f "$c" ] || continue
  grep -q "^version_info = 3\.10\." "$c" || { echo "GATE FAILED: $c is not Python 3.10"; exit 1; }
done
# f469-disco's usermods make the custom build; run it outside the repository,
# whose secp256k1/ directory would shadow the module
v=$(cd /tmp && "$MP" -c 'import sys, secp256k1; print("%d.%d" % sys.implementation.version[:2])' 2>/dev/null)
[ "$v" = "1.12" ] || { echo "GATE FAILED: $MP is not the custom MicroPython 1.12 build (${v:-missing})"; exit 1; }
"$MC" --version 2>/dev/null | grep -q "emitting mpy v5$" || { echo "GATE FAILED: $MC is not MicroPython 1.12's mpy-cross"; exit 1; }
rc=0
"$PY" -m black --target-version=py310 --check -q src tests || { echo "BLACK FAILED"; rc=1; }
for f in $(git diff --cached --name-only --diff-filter=AM -- 'src/*.py' ':!src/embit/util/*') $(git diff --name-only --diff-filter=AM -- 'src/*.py' ':!src/embit/util/*'); do
  "$MC" -o $H/mpy-out/x.mpy "$f" || { echo "MPY-CROSS FAILED: $f"; rc=1; }
done
IGNORE=""
if ! git ls-files --error-unmatch tests/tests/test_fuzz.py >/dev/null 2>&1; then
  IGNORE="--ignore=tests/tests/test_fuzz.py"
fi
(cd tests && MICROPYPATH=$PWD/../src:$PWD "$MP" ./run_tests.py > $H/gatemp.log 2>&1; echo $? > $H/gatemp.rc) &
(COVERAGE_FILE=$H/.cov310 "$PY" -m pytest -q -p no:cacheprovider --cov-report= $IGNORE > $H/gate310.log 2>&1; echo $? > $H/gate310.rc) &
wait
echo "py310: $(tail -1 $H/gate310.log)"
[ "$(cat $H/gate310.rc)" = "0" ] || { rc=1; grep -E "^(FAILED|ERROR)" $H/gate310.log | head -20; }
echo "micropython 1.12: $(tail -1 $H/gatemp.log)"
[ "$(cat $H/gatemp.rc)" = "0" ] || { rc=1; grep -B2 -A8 " FAIL$" $H/gatemp.log | head -20; }
[ $rc = 0 ] && echo "GATE OK" || echo "GATE FAILED"
exit $rc
