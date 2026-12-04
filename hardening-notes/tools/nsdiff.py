"""Compare two nsdump outputs:
.venv/bin/python hardening-notes/tools/nsdiff.py BEFORE.json AFTER.json"""

import json
import sys

a, b = (json.load(open(p)) for p in sys.argv[1:3])
print("before:", a.pop("__file__"), "\nafter: ", b.pop("__file__"))
for m in sorted(set(a) | set(b)):
    x, y = a.get(m, {}), b.get(m, {})
    gone = sorted(set(x) - set(y))
    new = sorted(set(y) - set(x))
    changed = sorted(n for n in set(x) & set(y) if x[n] != y[n])
    if gone or new or changed:
        print(m)
        for label, names, src in (
            ("gone", gone, x),
            ("new", new, y),
            ("changed", changed, y),
        ):
            if names:
                print(
                    "  %s: %s"
                    % (label, ", ".join("%s(%s)" % (n, src[n]) for n in names))
                )
