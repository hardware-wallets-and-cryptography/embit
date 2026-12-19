"""Print pure line coverage (and branch-inclusive coverage) from a coverage JSON report.

Usage: .venv/bin/python hardening-notes/tools/linecov.py coverage.json
"""

import json
import sys

FOCUS = [
    "compact",
    "script",
    "transaction",
    "psbt",
    "psbtview",
    "bip32",
    "ec",
    "bech32",
    "base58",
    "bip39",
]

data = json.load(open(sys.argv[1]))
tot_s = tot_c = 0
rows = []
for path, f in sorted(data["files"].items()):
    s = f["summary"]
    n, c = s["num_statements"], s["covered_lines"]
    tot_s += n
    tot_c += c
    name = path.split("src/embit/")[-1][:-3].replace("/", ".")
    line = 100.0 * c / n if n else 100.0
    rows.append((name, n, c, line, s["percent_covered"]))
for name, n, c, line, pc in rows:
    mark = ""
    if name in FOCUS:
        mark = "  <95" if line < 95 else "  ok"
    elif name.startswith("descriptor."):
        mark = "  <85" if line < 85 else "  ok"
    print(
        "%-28s %5d %5d  line %6.2f%%  (with branches %6.2f%%)%s"
        % (name, n, c, line, pc, mark)
    )
print("TOTAL line coverage: %.2f%% (%d/%d)" % (100.0 * tot_c / tot_s, tot_c, tot_s))
print("TOTAL with branches: %.2f%%" % data["totals"]["percent_covered"])
