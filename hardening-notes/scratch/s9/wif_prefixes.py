"""S9: what PrivateKey.from_wif() and a wpkh() descriptor make of every WIF
version byte, in four forms (32 bytes, 33 with the compression flag 01, 33 with
02, 31) and with a valid and an invalid secret. Run it in both trees and compare:

    PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s9/wif_prefixes.py OUT
"""

import sys

from embit import base58, ec
from embit.descriptor import Descriptor

SECRETS = {"valid": bytes(range(1, 33)), "zero": bytes(32)}
FORMS = {"32": b"", "33+01": b"\x01", "33+02": b"\x02", "31": None}


def outcome(f):
    try:
        return "ok " + f()
    except Exception as e:  # every outcome is recorded
        return "%s: %s" % (type(e).__name__, e)


def key_summary(k):
    net = None if k.network is None else k.network["name"]
    return "%s compressed=%s" % (net, k.compressed)


with open(sys.argv[1], "w") as out:
    for prefix in range(256):
        for sname, secret in SECRETS.items():
            for fname, flag in FORMS.items():
                body = secret[:31] if flag is None else secret + flag
                wif = base58.encode_check(bytes([prefix]) + body)
                key = outcome(lambda: key_summary(ec.PrivateKey.from_wif(wif)))
                desc = outcome(
                    lambda: Descriptor.from_string("wpkh(%s)" % wif).to_string()[:5]
                )
                out.write("%02x %s %s | %s | %s\n" % (prefix, sname, fname, key, desc))
