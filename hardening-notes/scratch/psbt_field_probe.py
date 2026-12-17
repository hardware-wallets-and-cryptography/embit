"""S3 probe: PSBT fields that Bitcoin Core rejects but embit accepted at 38a58ac.

Run from the repo root: .venv/bin/python <this file>. Each line should become
"rejected" once the PSBT field gaps (A-D in HARDENING_PROMPT_CONTINUE.md, section 3) are fixed; all 11 are since S5.
"""

from io import BytesIO
from binascii import unhexlify
from embit import compact
from embit.psbt import InputScope, OutputScope


def kv(k, v):
    return compact.to_bytes(len(k)) + k + compact.to_bytes(len(v)) + v


X = unhexlify("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
der = bytes(4) + (1).to_bytes(4, "little")
cases = [
    ("A in 0x17 internal key with key data", InputScope, kv(b"\x17\x00", X)),
    ("B in 0x17 duplicated", InputScope, kv(b"\x17", X) + kv(b"\x17", X)),
    ("A in 0x18 merkle root 31 bytes", InputScope, kv(b"\x18", bytes(31))),
    ("A in 0x18 merkle root with key data", InputScope, kv(b"\x18\x00", bytes(32))),
    ("B in 0x16 duplicated", InputScope, kv(b"\x16" + X, b"\x00" + der) * 2),
    (
        "C in 0x06 derivation value 2 bytes",
        InputScope,
        kv(b"\x06\x02" + X, b"\x01\x02"),
    ),
    ("D in 0x02 partial sig not DER", InputScope, kv(b"\x02\x02" + X, b"\x01")),
    ("A out 0x05 internal key with key data", OutputScope, kv(b"\x05\x00", X)),
    ("B out 0x05 duplicated", OutputScope, kv(b"\x05", X) * 2),
    ("B out 0x07 duplicated", OutputScope, kv(b"\x07" + X, b"\x00" + der) * 2),
    (
        "C out 0x02 derivation value 2 bytes",
        OutputScope,
        kv(b"\x02\x02" + X, b"\x01\x02"),
    ),
]
for name, cls, data in cases:
    try:
        cls.read_from(BytesIO(data + b"\x00"))
        print("ACCEPTED", name)
    except Exception as e:
        print("rejected", name, type(e).__name__, e)
