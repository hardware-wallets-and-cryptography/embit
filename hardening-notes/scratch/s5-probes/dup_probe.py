"""S5 group B: which duplicate keys does each scope accept, per compress mode?"""

from io import BytesIO
from binascii import unhexlify
from embit import compact
from embit.psbt import InputScope, OutputScope, CompressMode, PSBT
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from embit.script import Script


def kv(k, v):
    return compact.to_bytes(len(k)) + k + compact.to_bytes(len(v)) + v


X = unhexlify("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
SEC = b"\x02" + X
der = bytes(4) + (1).to_bytes(4, "little")
prev = Transaction(
    vin=[TransactionInput(bytes(32), 0)],
    vout=[TransactionOutput(1000, Script(b"\x51"))],
)
sig = unhexlify("3006020101020101") + b"\x01"
fields = {
    "in 0x00 non-witness utxo": (InputScope, b"\x00", prev.serialize()),
    "in 0x02 partial sig": (InputScope, b"\x02" + SEC, sig),
    "in 0x07 final scriptsig": (InputScope, b"\x07", b"\x51"),
    "in 0x08 final witness": (InputScope, b"\x08", b"\x01\x01\x51"),
    "in 0x16 tap derivation": (InputScope, b"\x16" + X, b"\x00" + der),
    "in 0x17 tap internal key": (InputScope, b"\x17", X),
    "in 0x18 tap merkle root": (InputScope, b"\x18", bytes(32)),
    "out 0x05 tap internal key": (OutputScope, b"\x05", X),
    "out 0x07 tap derivation": (OutputScope, b"\x07" + X, b"\x00" + der),
}
for name, (cls, k, v) in fields.items():
    row = []
    for mode in (CompressMode.KEEP_ALL, CompressMode.CLEAR_ALL, CompressMode.PARTIAL):
        scope = cls(compress=mode)
        if cls is InputScope:
            scope.txid, scope.vout = prev.txid(), 0
        try:
            for _ in range(2):
                scope.read_value(BytesIO(compact.to_bytes(len(v)) + v), k)
            row.append("ACCEPTED")
        except Exception as e:
            row.append("rejected(%s)" % type(e).__name__)
    print("%-28s KEEP_ALL %-22s CLEAR_ALL %-22s PARTIAL %s" % (name, *row))
