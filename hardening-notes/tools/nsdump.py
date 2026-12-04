"""Dump the public namespace of every embit module:
.venv/bin/python hardening-notes/tools/nsdump.py OUT.json
(run with PYTHONPATH=<tree>/src to pick the tree)."""

import importlib
import json
import pkgutil
import sys

import embit

out = {"__file__": embit.__file__}
for info in pkgutil.walk_packages(embit.__path__, "embit."):
    if ".prebuilt" in info.name or info.name.endswith("ctypes_secp256k1"):
        continue
    try:
        mod = importlib.import_module(info.name)
    except Exception as e:  # report, don't hide
        out[info.name] = {"<import error>": repr(e)}
        continue
    ns = {}
    for n in dir(mod):
        if n.startswith("_"):
            continue
        v = getattr(mod, n)
        kind = getattr(v, "__module__", None) or type(v).__name__
        ns[n] = "%s.%s" % (kind, getattr(v, "__name__", n))
    out[info.name] = ns
json.dump(out, open(sys.argv[1], "w"), indent=1, sort_keys=True)
