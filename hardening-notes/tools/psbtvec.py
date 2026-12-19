import re, sys
from io import BytesIO
from binascii import a2b_base64

sys.path.insert(0, sys.argv[1])
from embit.psbt import PSBT
from embit.psbtview import PSBTView

V = "hardening-notes/embit-vectors/dl/bitcoin-bips/"


def cases(bip):
    text = open(V + "bip-%s.mediawiki" % bip).read()
    body = text.split("==Test Vectors==", 1)[1].split("\n==", 1)[0]
    mode, label, out = None, None, []
    for line in body.splitlines():
        if line.startswith("The following are invalid"):
            mode = "invalid"
        elif line.startswith("The following are valid") or line.startswith(
            "The following tests are the timelock"
        ):
            mode = "valid"
        m = re.match(r"\* Case: (.*)", line)
        if m:
            label = m.group(1)
        m = re.match(r"\*\* Base64 String: <pre>([A-Za-z0-9+/=]+)</pre>", line)
        if m:
            out.append((mode, label, m.group(1)))
    return out


fails = 0
for bip in ("0174", "0370", "0371"):
    cs = cases(bip)
    for mode, label, b64 in cs:
        raw = a2b_base64(b64)
        r = {}
        try:
            p = PSBT.parse(raw)
            r["parse"] = "ok"
            again = PSBT.parse(p.serialize())
            r["rt"] = "ok" if again.serialize() == p.serialize() else "NOT IDEMPOTENT"
        except Exception as e:
            r["parse"] = type(e).__name__ + ":" + str(e)[:50]
        try:
            v = PSBTView.view(BytesIO(raw))
            for i in range(v.num_inputs):
                v.input(i)
            for i in range(v.num_outputs):
                v.output(i)
            r["view"] = "ok"
        except Exception as e:
            r["view"] = type(e).__name__ + ":" + str(e)[:50]
        bad = (
            mode == "valid"
            and (r["parse"] != "ok" or r["view"] != "ok" or r.get("rt") != "ok")
        ) or (mode == "invalid" and (r["parse"] == "ok" or r["view"] == "ok"))
        if bad:
            fails += 1
            print(bip, mode, "|", label[:70], "|", r)
    print(bip, len(cs), "cases")
print("fails", fails)
