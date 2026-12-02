"""Invalid arguments of pedersen_blind_generator_blind_sum(), each in its own
process: before the argument checks some aborted the process or read past the
buffers. Run from the repository root, in both trees:

DYLD_LIBRARY_PATH=$PWD/hardening-notes/embit-hardening/secp-lib \
PYTHONPATH=<tree>/src .venv/bin/python hardening-notes/scratch/s7/blind_sum_args.py
"""

import subprocess
import sys

SETUP = """
from embit.util import ctypes_secp256k1 as s
values = [7, 3, 4]
abfs = [bytes([i]) * 32 for i in (1, 2, 3)]
vbfs = [bytes([i]) * 32 for i in (4, 5, 6)]
def swap(lst, i, size):
    return lst[:i] + [b"\\x09" * size] + lst[i + 1:]
try:
    r = s.pedersen_blind_generator_blind_sum(%s)
    print("returned", r.hex()[:16])
except Exception as e:
    print(type(e).__name__ + ":", e)
"""

CASES = ["values, abfs, vbfs, %s" % n for n in ("-1", "3", "4", "2**64")]
CASES += ["[], [], [], 0"]
CASES += ["values, abfs[:2], vbfs, 1", "values, abfs, vbfs[:2], 1"]
CASES += ["values, abfs * 2, vbfs, 1"]
for i in range(3):
    for size in (0, 31, 33):
        CASES.append("values, swap(abfs, %d, %d), vbfs, 1" % (i, size))
        CASES.append("values, abfs, swap(vbfs, %d, %d), 1" % (i, size))

for case in CASES:
    r = subprocess.run(
        [sys.executable, "-c", SETUP % case], capture_output=True, text=True
    )
    if r.returncode:
        out = "exit %d %s" % (r.returncode, r.stderr.strip()[:60])
    else:
        out = r.stdout.strip()
    print("%-45s %s" % (case, out))
