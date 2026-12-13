"""S8: run every test method of embit's MicroPython test package and keep
going past failures (tests/unittest.py, the shim, stops at the first one).
Prints one line per test (ok, skip, FAIL or ERROR with the exception) and a
summary; naming tests also prints their tracebacks. From <tree>/tests:

cd <tree>/tests && MICROPYPATH=<tree>/src:<tree>/tests \\
    hardening-notes/embit-hardening/mp112/bin/micropython \\
    <repo>/hardening-notes/scratch/s8/mp_suite.py [module] [test_name...]

module defaults to "tests" (the package run_tests.py runs).
"""

import gc
import sys
import unittest

mod = sys.argv[1] if len(sys.argv) > 1 else "tests"
only = sys.argv[2:]
m = __import__(mod)
for part in mod.split(".")[1:]:
    m = getattr(m, part)
counts = {"ok": 0, "FAIL": 0, "ERROR": 0, "skip": 0}
for cname in sorted(dir(m)):
    c = getattr(m, cname)
    if not isinstance(c, type) or not issubclass(c, unittest.TestCase):
        continue
    if c is unittest.TestCase:
        continue
    for name in sorted(dir(c)):
        if not name.startswith("test") or (only and name not in only):
            continue
        o = None
        gc.collect()
        o = c()
        getattr(o, "setUp", lambda: None)()
        try:
            getattr(o, name)()
            st, info = "ok", ""
        except unittest.SkipTest as e:
            st, info = "skip", str(e.args[0] if e.args else "")
        except AssertionError as e:
            st, info = "FAIL", "AssertionError: %s" % (e.args[0] if e.args else "")
        except Exception as e:
            if only:
                sys.print_exception(e)
            st, info = "ERROR", "%s: %s" % (
                type(e).__name__,
                e.args[0] if e.args else "",
            )
        finally:
            getattr(o, "tearDown", lambda: None)()
        counts[st] += 1
        print("%s.%s %s %s" % (c.__name__, name, st, info[:160]))
print("SUMMARY", counts)
