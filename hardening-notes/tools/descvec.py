"""Scratch: extract BIP380-389 descriptor vectors and evaluate embit."""

import re, sys, glob, os

TT = re.compile(r"<tt>(.*?)</tt>")


def sections(path):
    text = open(path, encoding="utf-8").read()
    body = text.split("==Test Vectors==", 1)[1]
    body = re.split(r"\n==[^=]", body, 1)[0]
    mode, out, cur = None, [], None
    for line in body.splitlines():
        s = line.strip()
        if not s.startswith("*"):
            low = s.lower()
            if "invalid" in low:
                mode = "invalid"
            elif "valid" in low:
                mode = "valid"
            elif "checksum" in low:
                mode = "checksum"
            continue
        tts = TT.findall(s)
        if not tts:
            continue
        if s.startswith("**"):
            if cur is not None:
                cur["sub"].append(tts[-1])
            continue
        label = s.split("<tt>")[0].lstrip("* ").rstrip(": ")
        cur = {"mode": mode, "desc": tts[-1], "label": s, "sub": []}
        out.append(cur)
    return out


if __name__ == "__main__":
    import json

    allv = {}
    for p in sorted(glob.glob(os.path.join(sys.argv[1], "bip-03[89]*.mediawiki"))):
        allv[os.path.basename(p)] = sections(p)
    for k, v in allv.items():
        from collections import Counter

        print(k, Counter(e["mode"] for e in v))
    json.dump(allv, open("hardening-notes/embit-vectors/desc.json", "w"), indent=1)
