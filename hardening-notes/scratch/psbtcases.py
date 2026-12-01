import re

V = "hardening-notes/embit-vectors/dl/bitcoin-bips/"
LEADS = (
    ("The following are invalid PSBTs", "invalid"),
    ("The following are valid PSBTs", "valid"),
    ("Fails Signer checks", "signer"),
    ("The private keys in the tests below", "role"),
    ("The following tests are the timelock", "timelock"),
)


def cases(bip):
    text = open(V + "bip-%s.mediawiki" % bip, encoding="utf-8").read()
    body = text.split("==Test Vectors==", 1)[1].split("\n==", 1)[0]
    kind, label, out = None, None, []
    for line in body.splitlines():
        for lead, k in LEADS:
            if line.startswith(lead):
                kind, label = k, None
        m = re.match(r"\* Case: (.*)", line)
        if m:
            label = m.group(1)
        m = re.match(r"\*\* Base64 String: <pre>([A-Za-z0-9+/=]+)</pre>", line)
        if m:
            out.append((kind, label, m.group(1)))
    return out
