"""S5 (M5): accept/reject right at each script size limit. Prints one line per
case; run against both trees (PYTHONPATH) and compare. The scripts include a
v:older(n), whose OP_VERIFY the running count leaves out."""

import time
from io import BytesIO
from embit import ec
from embit.descriptor import Descriptor
from embit.descriptor.miniscript import Miniscript

K = ec.PrivateKey(bytes([7]) * 32).get_public_key().sec().hex()
X = K[2:]


def push(n):
    return (
        1
        if n <= 16
        else 2 if n <= 0x7F else 3 if n <= 0x7FFF else 4 if n <= 0x7FFFFF else 5
    )


def script(target, key):
    # and_v(v:older(n),thresh(1,pk(key),a:0,...)): v:older(n) is push(n)+2 bytes,
    # thresh(1,pk(key)) is 1+len(pk)+1, each ,a:0 adds 4
    base = 1 + (len(key) // 2 + 2) + 1
    for n in (1, 17, 128, 32768, 8388608):
        rest = target - base - push(n) - 2
        if rest >= 0 and rest % 4 == 0:
            return "and_v(v:older(%d),thresh(1,pk(%s)%s))" % (
                n,
                key,
                ",a:0" * (rest // 4),
            )
    raise ValueError(target)


for name, template, limit, key, taproot in (
    ("sh", "sh(%s)", 520, K, False),
    ("wsh", "wsh(%s)", 3600, K, False),
    ("sh-wsh", "sh(wsh(%s))", 3600, K, False),
    ("tr", "tr(" + X + ",%s)", 329482, X, True),
):
    for target in (limit - 1, limit, limit + 1, limit + 2):
        ms = script(target, key)
        size = len(
            Miniscript.read_from(BytesIO(ms.encode()), taproot=taproot).compile()
        )
        assert size == target, (size, target)
        t = time.perf_counter()
        try:
            Descriptor.from_string(template % ms)
            r = "ok"
        except Exception as e:
            r = "%s: %s" % (type(e).__name__, e)
        print("%-6s %6d %s (%.2fs)" % (name, size, r, time.perf_counter() - t))
