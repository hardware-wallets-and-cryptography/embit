"""The lines and branches a coverage JSON report marks as missing, with their
source, for one module at a time (T8).

Usage (from the repository root):
.venv/bin/python hardening-notes/scratch/s9/missing.py COV.json MODULE...

MODULE is a path under src/embit (psbt.py, descriptor/miniscript.py). Make the
report with the M9 command on Python 3.10, for example:

    COVERAGE_FILE=<file> hardening-notes/embit-hardening/py310/bin/python -m pytest \
        -q -p no:cacheprovider --cov=embit --cov-branch --cov-report=json:COV.json
"""

import json
import sys


def enclosing(src, n):
    """The nearest def or class line above line n (1-based)."""
    for i in range(n - 1, 0, -1):
        s = src[i - 1].lstrip()
        if s.startswith(("def ", "class ", "async def ")):
            return "%d %s" % (i, s.rstrip())
    return "(module)"


def main():
    report = json.load(open(sys.argv[1]))
    for module in sys.argv[2:]:
        key = "src/embit/" + module
        data = report["files"][key]
        src = open(key).read().splitlines()
        missing = set(data["missing_lines"])
        arcs = {}
        for a, b in data.get("missing_branches", []):
            if a not in missing:
                arcs.setdefault(a, []).append(b)
        s = data["summary"]
        print(
            "== %s: %d of %d lines missing, %d partial branch lines"
            % (module, len(missing), s["num_statements"], len(arcs))
        )
        last_scope = None
        for n in sorted(missing | set(arcs)):
            scope = enclosing(src, n)
            if scope != last_scope:
                print("  -- in", scope)
                last_scope = scope
            mark = "MISS" if n in missing else "->%s" % ",".join(map(str, arcs[n]))
            print("  %5d %-8s %s" % (n, mark, src[n - 1].rstrip()))


main()
