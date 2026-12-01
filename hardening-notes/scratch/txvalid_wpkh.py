import json, sys
from binascii import unhexlify
from embit import ec
from embit.script import Script
from embit.transaction import Transaction

rows = json.load(open(sys.argv[1]))
checked = bad = 0
for row in rows:
    if len(row) != 3 or not isinstance(row[0], list):
        continue
    prevouts, raw, flags = row
    tx = Transaction.parse(unhexlify(raw))
    info = {(p[0], p[1]): (p[2], p[3] if len(p) > 3 else None) for p in prevouts}
    for i, inp in enumerate(tx.vin):
        asm, amount = info.get((inp.txid.hex(), inp.vout), (None, None))
        toks = asm.split() if asm else []
        if (
            len(toks) != 3
            or toks[0] not in ("0", "0x00")
            or toks[1] != "0x14"
            or amount is None
        ):
            continue
        h160 = unhexlify(toks[2][2:])
        wit = inp.witness.items if inp.witness else []
        if len(wit) != 2:
            continue
        sig, pubb = wit
        ht = sig[-1]
        try:
            pub = ec.PublicKey.parse(pubb)
            code = Script(b"\x76\xa9\x14" + h160 + b"\x88\xac")
            h = tx.sighash_segwit(i, code, amount, ht)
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
print("p2wpkh checked", checked, "bad", bad)
