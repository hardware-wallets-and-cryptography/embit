"""Readers of the upstream test vector files in data/vectors, see its
README.md.

They run on CPython and on MicroPython 1.12: they don't use re, and they read
the files line by line and keep only the lines they need, as MicroPython has
2 MB of heap and the largest file is 150 KB.
"""

import json
from binascii import a2b_base64

_HERE = __file__.replace("\\", "/").rsplit("/", 1)
DIR = (_HERE[0] if len(_HERE) > 1 else ".") + "/data/vectors/"
BIPS = "bitcoin-bips/"


def read_lines(name):
    """The lines of a file in data/vectors, without their line endings."""
    with open(DIR + name, encoding="utf-8") as f:
        for line in f:
            yield line.rstrip("\r\n")


def section(name, start="==Test Vectors==", stop=None):
    """The lines of a BIP after the first line that contains start, up to the
    next heading of the same level, or up to the first line that starts with
    stop. A generator, so that the file isn't kept in memory."""
    level = len(start) - len(start.lstrip("="))
    inside = False
    for line in read_lines(BIPS + name):
        if not inside:
            inside = start in line
        elif stop is not None and line.startswith(stop):
            return
        elif (
            stop is None
            and line.startswith("=" * level)
            and not line.startswith("=" * (level + 1))
        ):
            return
        else:
            yield line


def _after(line, lead, end):
    """The text between lead, at the start of line, and the first end after
    it; None if line doesn't start with lead or has no end."""
    if not line.startswith(lead):
        return None
    stop = line.find(end, len(lead))
    return line[len(lead) : stop] if stop >= 0 else None


def tt(text):
    """The text of "<tt>text</tt>", None if it isn't that."""
    inner = _after(text, "<tt>", "</tt>")
    return inner if inner is not None and text.endswith("</tt>") else None


# BIP32


def _index(text):
    """A child index of a BIP32 path, "1" or "0H"."""
    if text.endswith("H"):
        return int(text[:-1]) + 0x80000000
    return int(text)


def bip32():
    """BIP32's test vectors: (seed, path, xpub, xprv) for each chain of
    vectors 1 to 4, and (key, reason) for each invalid key of vector 5. The
    seed is hex; the path is a list of indexes, from 2^31 if hardened."""
    chains, invalid, seed, path, xpub = [], [], None, None, None
    for line in section("bip-0032.mediawiki"):
        if line.startswith("Seed (hex): "):
            seed = line[12:].strip()
        elif line.startswith("* Chain m"):
            path = line[9:].replace("<sub>H</sub>", "H")
            path = [_index(i) for i in path.split("/")[1:]]
            xpub = None
        elif line.startswith("** ext pub: "):
            xpub = line[12:].strip()
        elif line.startswith("** ext prv: "):
            chains.append((seed, path, xpub, line[12:].strip()))
        elif line.startswith("* "):
            key, reason = line[2:].split(" ", 1)
            invalid.append((key, reason.strip()[1:-1]))
    return chains, invalid


# BIP39


def bip39():
    """python-mnemonic's English test vectors: (entropy, mnemonic, seed, xprv)
    with hex entropy and seed. The passphrase is "TREZOR"."""
    rows, inside = [], False
    for line in read_lines("python-mnemonic/vectors.json"):
        if inside:
            if line.startswith("    ]"):
                break
            rows.append(line)
        else:
            inside = line.startswith('    "english": [')
    return [tuple(v) for v in json.loads("[" + "".join(rows) + "]")]


# SLIP-0039


def slip39():
    """python-shamir-mnemonic's test vectors: (description, mnemonics,
    secret, xprv) with a hex secret; secret and xprv are empty for the
    invalid ones. The passphrase is "TREZOR"."""
    with open(DIR + "python-shamir-mnemonic/vectors.json", encoding="utf-8") as f:
        return [tuple(v) for v in json.load(f)]


# BIP85


def bip85():
    """BIP85's test cases: a dict of the fields of each case that has a
    root key and a path, such as "PATH" and "DERIVED ENTROPY", and "case",
    the heading above it. BIP85-DRNG's case has no root key, so isn't one."""
    cases, case, heading = [], None, None
    for line in section("bip-0085.mediawiki", "==Specification==", "==Backwards"):
        if line.startswith("="):
            heading = line.strip("= ")
            continue
        if not line.startswith("*"):
            continue
        field = line[1:].strip()
        colon, equal = field.find(": "), field.find("=")
        cut = min(i for i in (colon, equal, len(field)) if i >= 0)
        key, value = field[:cut], field[cut + (2 if cut == colon else 1) :]
        if key == "MASTER BIP32 ROOT KEY":
            case = {"case": heading}
            cases.append(case)
        if case is not None:
            case[key] = value.strip()
    return [
        c for c in cases if c["MASTER BIP32 ROOT KEY"][:4] == "xprv" and "PATH" in c
    ]


def bip85_path(path):
    """The indexes after 83696968' of a BIP85 path, without the hardened
    bit: "m/83696968'/39'/0'/12'/0'" is [39, 0, 12, 0]."""
    parts = path.split("/")
    if parts[:2] != ["m", "83696968'"] or any(p[-1:] != "'" for p in parts[2:]):
        raise ValueError(path)
    return [int(p[:-1]) for p in parts[2:]]


# BIP173 and BIP350

BECH32_LISTS = (
    ("The following strings are valid", "valid"),
    ("The following string are not valid", "invalid"),
    ("The following list gives valid segwit addresses", "valid addresses"),
    ("The following list gives invalid segwit addresses", "invalid addresses"),
)


def _bech32_item(line):
    """(string, rest of the line) of an item of a BIP173 or BIP350 list:
    "* <tt>a12uel5l</tt>", "* 0x20 + <tt>1nwldj5</tt>: reason",
    "* <tt>de1lg7wt</tt> + 0xFF: reason", "* <tt>address</tt>: <tt>script</tt>".
    None if the line isn't one."""
    if not line.startswith("* "):
        return None
    rest, before = line[2:], ""
    if rest[:2] == "0x" and rest[4:11] == " + <tt>":
        before, rest = chr(int(rest[2:4], 16)), rest[7:]
    text = _after(rest, "<tt>", "</tt>")
    if text is None or "<" in text:
        return None
    rest = rest[len(text) + 9 :]
    if rest[:5] == " + 0x":
        text, rest = text + chr(int(rest[5:7], 16)), rest[7:]
    return before + text, rest[2:] if rest[:2] == ": " else None


def bech32_lists(name):
    """The test vector lists of BIP173 or BIP350, a dict from the keys of
    BECH32_LISTS to lists of (string, rest of the line)."""
    lists, current = {}, None
    for line in read_lines(BIPS + name):
        if line.startswith("="):
            current = None
        for lead, key in BECH32_LISTS:
            if line.startswith(lead):
                current = lists.setdefault(key, [])
        item = _bech32_item(line)
        if item is not None and current is not None:
            current.append(item)
    return lists


# BIP174, BIP370 and BIP371

PSBT_LISTS = (
    ("The following are invalid PSBTs", "invalid"),
    ("The following are valid PSBTs", "valid"),
    ("Fails Signer checks", "signer checks"),
    ("The private keys in the tests below", "roles"),
    ("The following tests are the timelock", "lock times"),
)
_BASE64 = "** Base64 String: <pre>"
_LOCK_TIME = "The timelock for the following PSBTs "


def psbts(lines):
    """Each list of PSBTs of the test vectors section of a BIP, as (case,
    PSBT, lock time) items. The lock time is what BIP370's lock time tests
    expect, None if it can't be computed."""
    lists, current, case, lock_time = {}, None, None, None
    for line in lines:
        for lead, key in PSBT_LISTS:
            if line.startswith(lead):
                current = lists.setdefault(key, [])
        if line.startswith(_LOCK_TIME):
            rest = line[len(_LOCK_TIME) :]
            if rest.startswith("should be computed to be "):
                digits = rest[25:]
                end = 0
                while end < len(digits) and digits[end].isdigit():
                    end += 1
                lock_time = int(digits[:end])
            elif rest.startswith("cannot be computed"):
                lock_time = None
        if line.startswith("* Case: "):
            case = line[8:]
        data = _after(line, _BASE64, "</pre>")
        if data is not None:
            current.append((case, a2b_base64(data), lock_time))
            case = None
    return lists


def psbt_signers(lines):
    """BIP174's signer tests, as (WIF keys, PSBT to sign, expected PSBT).

    The role tests are blocks that start after an empty line with "Given ",
    "An " or "A ". The signers' keys are "* <tt>key</tt> (<tt>path</tt>)"."""
    blocks, previous = [], None
    for line in lines:
        if blocks:
            if previous == "" and (
                line[:6] == "Given " or line[:3] == "An " or line[:2] == "A "
            ):
                blocks.append([])
            blocks[-1].append(line)
        elif "The private keys in the tests below" in line:
            blocks.append([line])
        previous = line
    signers, unsigned = [], None
    for block in blocks:
        found = [_after(line, _BASE64, "</pre>") for line in block]
        found = [a2b_base64(p) for p in found if p is not None]
        keys = [tt(line[2:].split(" ", 1)[0]) for line in block if line[:6] == "* <tt>"]
        keys = [k for k in keys if k and k[0] == "c" and len(k) == 52]
        if block[0].startswith("An updater which adds SIGHASH_ALL"):
            unsigned = found[0]
        elif keys:
            signers.append((keys, unsigned, found[0]))
    return signers


def psbt_root(lines):
    """The master key of BIP174's role tests, as a string."""
    lead = "* Extended Private Key: <pre>"
    for line in lines:
        key = _after(line, lead, "</pre>")
        if key is not None:
            return key
    raise ValueError("no extended private key")
