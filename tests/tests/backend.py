"""Skips for tests that need the libsecp256k1 (ctypes) backend.

Without a library the suite runs on the pure-Python backend and these tests
skip. With EMBIT_REQUIRE_BACKEND set to anything but 0, as in the CI job that
builds the library, they fail instead: a library that didn't load, or lacks a
module, can't pass unnoticed.
"""

import os
from unittest import skipUnless

REQUIRE_BACKEND = os.environ.get("EMBIT_REQUIRE_BACKEND", "0") not in ("", "0")


def skip_unless_backend(available, reason):
    """skipUnless(available, reason) for a test function or TestCase class,
    failing its tests instead under EMBIT_REQUIRE_BACKEND"""
    if available or not REQUIRE_BACKEND:
        return skipUnless(available, reason)

    def fail(*args, **kwargs):
        raise AssertionError("EMBIT_REQUIRE_BACKEND is set, but " + reason)

    def decorate(obj):
        if not isinstance(obj, type):
            return fail
        for name in dir(obj):
            if name.startswith("test"):
                setattr(obj, name, fail)
        return obj

    return decorate
