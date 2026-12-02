"""What PSET.blind() hands to pedersen_blind_generator_blind_sum() as the last
value blinding factor when it skips outputs whose asset isn't 32 bytes.

Run from the repository root with the ctypes backend:
DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib \
    .venv/bin/python hardening-notes/scratch/s7/blind_sum_pset.py [abort]
"""

import re
import subprocess
import sys

from embit.ec import PrivateKey
from embit.hashes import tagged_hash
from embit.liquid.pset import PSET

KEY = PrivateKey.from_string("L2U2zGBgimb2vNee3bTw2y936PDJZXq3p7nMXEWuPP5MmpE1nCfv")


def fixture():
    src = open("tests/tests/test_liquid.py").read()
    b64 = re.search(r'def test_blind_unblind.*?b64pset = "([^"]+)"', src, re.S)
    pset = PSET.from_string(b64.group(1))
    pset.unblind(KEY)
    return pset


def zero_constants():
    return [
        c
        for c in PSET.blind.__code__.co_consts
        if isinstance(c, bytes) and len(c) == 32
    ]


def blind(pset):
    # serialized and parsed again: the crafted fields come from PSET bytes
    pset = PSET.parse(pset.serialize())
    try:
        pset.blind(tagged_hash("liquid/blinding_seed", KEY.secret))
    except Exception as e:
        return pset, "%s: %s" % (type(e).__name__, e)
    return pset, "no error"


def only_last_output_blinds(pset):
    # outputs 0 and 1 don't blind; output 2 does, with a 33-byte asset that
    # blind() leaves out of the sum, so the sum ends with input 1
    pset.outputs[0].blinding_pubkey = None
    pset.outputs[1].blinding_pubkey = None
    pset.outputs[2].asset = b"\x01" + pset.outputs[2].asset


if len(sys.argv) > 1 and sys.argv[1] == "abort":
    # every blinding output skipped: n_inputs = 2 - 3 = -1, a huge size_t
    pset = fixture()
    for out in pset.outputs[:3]:
        out.asset = b"\x01" + out.asset
    print(blind(pset)[1], flush=True)
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "short":
    # a 1-byte value blinding factor in input 1, read as 32 bytes
    pset = fixture()
    pset.inputs[1].value_blinding_factor = b"\x01"
    pset, err = blind(pset)
    print(err, flush=True)
    sys.exit(0)

pset = fixture()
only_last_output_blinds(pset)
before = bytes(bytearray(pset.inputs[1].value_blinding_factor))
pset, err = blind(pset)
print("blind():", err)
print(
    "input 1 value blinding factor changed:",
    pset.inputs[1].value_blinding_factor != before,
)

pset = fixture()
only_last_output_blinds(pset)
pset.inputs[1].value_blinding_factor = None
print("blind():", blind(pset)[1])
print(
    "b'\\x00' * 32 constants of blind() still zero:",
    [c == bytes(32) for c in zero_constants()],
)

r = subprocess.run([sys.executable, __file__, "abort"], capture_output=True, text=True)
print(
    "every blinding output skipped: exit code",
    r.returncode,
    r.stdout.strip(),
    r.stderr.strip(),
)
r = subprocess.run([sys.executable, __file__, "short"], capture_output=True, text=True)
print(
    "1-byte input factor: exit code", r.returncode, r.stdout.strip(), r.stderr.strip()
)
