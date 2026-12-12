"""S5 group D: psbt._check_partial_sig against a literal translation of Bitcoin
Core's IsValidSignatureEncoding() and IsDefinedHashtypeSignature()
(src/script/interpreter.cpp at 4cf0f7c8), over the partial signatures of the
test and vector PSBTs, their mutations, edge cases and random bytes."""

import re, glob, random
from binascii import a2b_base64
from embit.psbt import PSBT, PSBTError, _check_partial_sig
from embit.liquid.pset import PSET


def core(sig):
    if len(sig) == 0:  # sig.empty() in PSBTInput::Unserialize
        return False
    # IsValidSignatureEncoding
    if len(sig) < 9:
        return False
    if len(sig) > 73:
        return False
    if sig[0] != 0x30:
        return False
    if sig[1] != len(sig) - 3:
        return False
    lenR = sig[3]
    if 5 + lenR >= len(sig):
        return False
    lenS = sig[5 + lenR]
    if lenR + lenS + 7 != len(sig):
        return False
    if sig[2] != 0x02:
        return False
    if lenR == 0:
        return False
    if sig[4] & 0x80:
        return False
    if lenR > 1 and sig[4] == 0x00 and not (sig[5] & 0x80):
        return False
    if sig[lenR + 4] != 0x02:
        return False
    if lenS == 0:
        return False
    if sig[lenR + 6] & 0x80:
        return False
    if lenS > 1 and sig[lenR + 6] == 0x00 and not (sig[lenR + 7] & 0x80):
        return False
    # IsDefinedHashtypeSignature
    t = sig[-1] & 0x7F
    return 1 <= t <= 3


def mine(sig):
    try:
        _check_partial_sig(sig)
        return True
    except PSBTError:
        return False


sigs = set()
for f in glob.glob("tests/tests/*.py") + glob.glob(
    "tests/tests/data/**/*", recursive=True
):
    try:
        text = open(f).read()
    except Exception:
        continue
    for b in re.findall(r"cHNi[dl]P8[A-Za-z0-9+/=]+|cHNldP8[A-Za-z0-9+/=]+", text):
        try:
            raw = a2b_base64(b)
            p = (PSET if raw.startswith(b"pset") else PSBT).parse(raw)
        except Exception:
            continue
        for inp in p.inputs:
            sigs.update(inp.partial_sigs.values())
print(
    len(sigs),
    "partial signatures in valid test and vector PSBTs,",
    sum(core(s) for s in sigs),
    "valid in Core's terms",
)
rng = random.Random(5)
cases = list(sigs)
for s in list(sigs):
    for i in range(len(s)):
        for d in (1, 0x7F, 0x80, 0xFF):
            cases.append(s[:i] + bytes([s[i] ^ d]) + s[i + 1 :])
        cases.append(s[:i])
        cases.append(s[:i] + s[i + 1 :])
    cases.append(s + b"\x00")
for lr in range(0, 35):
    for ls in range(0, 35):
        for r0 in (0x00, 0x01, 0x7F, 0x80):
            for s0 in (0x00, 0x01, 0x80):
                for t in (0, 1, 2, 3, 4, 0x81, 0x83, 0x84, 0xFF):
                    r = bytes([r0]) + bytes([0x81] * (lr - 1)) if lr else b""
                    sv = bytes([s0]) + bytes([0x01] * (ls - 1)) if ls else b""
                    body = b"\x02" + bytes([lr]) + r + b"\x02" + bytes([ls]) + sv
                    cases.append(b"\x30" + bytes([len(body)]) + body + bytes([t]))
for _ in range(200000):
    cases.append(bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 80))))
bad = [c for c in cases if core(c) != mine(c)]
print(len(cases), "cases,", sum(map(core, cases)), "valid,", len(bad), "disagree")
for c in bad[:5]:
    print(c.hex(), core(c), mine(c))
