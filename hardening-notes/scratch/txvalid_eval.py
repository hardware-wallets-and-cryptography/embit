import json, sys
from binascii import unhexlify
from embit import ec
from embit.script import Script
from embit.transaction import Transaction

OPS = {"DUP": 0x76, "HASH160": 0xA9, "EQUALVERIFY": 0x88, "CHECKSIG": 0xAC}


def asm(s):
    out = b""
    for tok in s.split():
        if tok.startswith("0x"):
            out += unhexlify(tok[2:])
        elif tok in OPS:
            out += bytes([OPS[tok]])
        else:
            return None
    return out


def pushes(data):
    items, i = [], 0
    while i < len(data):
        n = data[i]
        if not 1 <= n <= 75:
            return None
        items.append(data[i + 1 : i + 1 + n])
        i += 1 + n
    return items


rows = json.load(open(sys.argv[1]))
checked = bad = 0
for row in rows:
    if len(row) != 3 or not isinstance(row[0], list):
        continue
    prevouts, raw, flags = row
    tx = Transaction.parse(unhexlify(raw))
    scripts = {(p[0], p[1]): asm(p[2]) for p in prevouts}
    for i, inp in enumerate(tx.vin):
        spk = scripts.get((inp.txid.hex(), inp.vout))
        if spk is None or not (
            spk.startswith(b"\x76\xa9\x14")
            and len(spk) == 25
            or spk[-1:] == b"\xac"
            and len(spk) in (35, 67)
        ):
            continue
        items = pushes(inp.script_sig.data)
        if not items:
            continue
        sig = items[0]
        pub = (
            ec.PublicKey.parse(items[1])
            if len(items) == 2
            else ec.PublicKey.parse(spk[1:-1])
        )
        ht = sig[-1]
        if ht & 0x7F not in (1, 2, 3):
            continue
        try:
            h = tx.sighash_legacy(i, Script(spk), ht)
            ok = pub.verify(ec.Signature.parse(sig[:-1]), h)
        except Exception as e:
            ok = "ERR %s %s" % (type(e).__name__, e)
        checked += 1
        if ok is not True:
            bad += 1
            print(
                "FAIL",
                tx.txid().hex()[:16],
                "input",
                i,
                "hashtype",
                hex(ht),
                "outputs",
                len(tx.vout),
                ok,
            )
print("checked", checked, "bad", bad)
