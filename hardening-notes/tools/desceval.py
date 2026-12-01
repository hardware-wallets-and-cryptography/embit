import json, sys

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "src")
from embit.descriptor import Descriptor
from embit.descriptor.arguments import Key

V = json.load(open("hardening-notes/embit-vectors/desc.json"))
ALLOWED = (Exception,)


def scripts(d, n):
    out = []
    if d.is_wildcard:
        for i in range(n):
            out.append(d.derive(i).script_pubkey().data.hex())
    else:
        out.append(d.script_pubkey().data.hex())
    return out


res = {"pass": [], "fail": []}
for bip, entries in V.items():
    for e in entries:
        mode, desc, sub = e["mode"], e["desc"], e["sub"]
        tag = "%s %s" % (bip[4:8], mode)
        if mode == "checksum":
            continue
        try:
            if bip == "bip-0380.mediawiki":
                Key.from_string(desc)
            else:
                d = Descriptor.from_string(desc)
            ok_parse, err = True, None
        except Exception as ex:
            ok_parse, err = False, "%s: %s" % (type(ex).__name__, str(ex)[:70])
        if mode == "invalid":
            (res["pass"] if not ok_parse else res["fail"]).append(
                (tag, "ACCEPTED", e["label"][:150])
            )
            continue
        if not ok_parse:
            res["fail"].append((tag, "REJECTED " + err, desc[:110]))
            continue
        if bip == "bip-0380.mediawiki" or not sub:
            res["pass"].append((tag, "", desc))
            continue
        try:
            if bip == "bip-0389.mediawiki":
                got, want = [], []
                for i, exp in enumerate(sub):
                    de = Descriptor.from_string(exp)
                    got.append(scripts(d.branch(i), 3))
                    want.append(scripts(de, 3))
            else:
                got, want = scripts(d, len(sub)), sub
            (res["pass"] if got == want else res["fail"]).append(
                (
                    tag,
                    (
                        ""
                        if got == want
                        else "WRONG SCRIPT %s != %s" % (str(got)[:60], str(want)[:60])
                    ),
                    desc[:110],
                )
            )
        except Exception as ex:
            res["fail"].append(
                (
                    tag,
                    "SCRIPT ERR %s: %s" % (type(ex).__name__, str(ex)[:60]),
                    desc[:110],
                )
            )
print("pass", len(res["pass"]), "fail", len(res["fail"]))
for t, why, d in res["fail"]:
    print("%s | %s | %s" % (t, why, d))
