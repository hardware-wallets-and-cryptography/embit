import re, sys
from binascii import hexlify
from embit import bech32
from embit.script import address_to_scriptpubkey
from embit.base import EmbitError

ITEM = re.compile(
    r"^\* (?:0x([0-9A-F]{2}) \+ )?<tt>(.*?)</tt>(?: \+ 0x([0-9A-F]{2}))?(?::\s*(.*))?"
)


def sections(path):
    out = {"valid": [], "invalid": [], "valid_addr": [], "invalid_addr": []}
    cur = None
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.startswith("The following strings are valid"):
            cur = "valid"
        elif line.startswith("The following string are not valid"):
            cur = "invalid"
        elif line.startswith("The following list gives valid segwit addresses"):
            cur = "valid_addr"
        elif line.startswith("The following list gives invalid segwit addresses"):
            cur = "invalid_addr"
        elif line.startswith("==="):
            cur = None if "Test vectors" not in line else cur
        m = ITEM.match(line)
        if m and cur:
            pre, s, post, rest = m.groups()
            if pre:
                s = chr(int(pre, 16)) + s
            if post:
                s = s + chr(int(post, 16))
            out[cur].append((s, rest))
    return out


D = "hardening-notes/embit-vectors/dl/bitcoin-bips/"
for bip, enc in (
    ("bip-0173.mediawiki", bech32.Encoding.BECH32),
    ("bip-0350.mediawiki", bech32.Encoding.BECH32M),
):
    s = sections(D + bip)
    print("==", bip, {k: len(v) for k, v in s.items()})
    for v, _ in s["valid"]:
        r = bech32.bech32_decode(v)
        print("valid", repr(v[:30]), "OK" if r[0] == enc else "FAIL %r" % (r,))
    for v, why in s["invalid"]:
        r = bech32.bech32_decode(v)
        print("invalid", repr(v[:30]), "OK" if r[0] != enc else "FAIL %r" % (r,), why)
    for v, rest in s["valid_addr"]:
        spk = re.match(r"<tt>([0-9a-f]+)</tt>", rest).group(1)
        res = []
        for hrp in ("bc", "tb"):
            ver, prog = bech32.decode(hrp, v)
            if ver is not None:
                op = ver + 0x50 if ver else 0
                res.append(hexlify(bytes([op, len(prog)] + prog)).decode() == spk)
        try:
            a = hexlify(address_to_scriptpubkey(v).data).decode() == spk
        except Exception as e:
            a = "%s: %s" % (type(e).__name__, e)
        print("valid_addr", v[:20], "decode", res, "a2s", a)
    for v, why in s["invalid_addr"]:
        dec = [bech32.decode(hrp, v) for hrp in ("bc", "tb")]
        try:
            a = "ACCEPTED " + hexlify(address_to_scriptpubkey(v).data).decode()
        except (EmbitError, ValueError) as e:
            a = "raised %s" % type(e).__name__
        except Exception as e:
            a = "UNEXPECTED %s: %s" % (type(e).__name__, e)
        print(
            "invalid_addr",
            v[:20],
            (
                "decode-fails"
                if all(d == (None, None) for d in dec)
                else "DECODED %r" % dec
            ),
            a,
            "|",
            why,
        )
