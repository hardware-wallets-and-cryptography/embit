import cProfile, pstats, time, sys
from embit.descriptor import Descriptor

K = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
XPUB = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Ru"
    "pje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)


def balanced(leaves):
    while len(leaves) > 1:
        leaves = [
            "{%s,%s}" % (leaves[i], leaves[i + 1]) if i + 1 < len(leaves) else leaves[i]
            for i in range(0, len(leaves), 2)
        ]
    return leaves[0]


shapes = {
    "wsh thresh 02K": lambda n: "wsh(thresh(1,pk(02%s)%s))"
    % (K, ",s:pk(02%s)" % K * n),
    "tr leaves xonly": lambda n: "tr(%s,%s)" % (K, balanced(["pk(%s)" % K] * n)),
    "tr leaves xpub": lambda n: "tr(%s,%s)"
    % (K, balanced(["pk(%s/%d/*)" % (XPUB, i) for i in range(n)])),
}
for name, mk in shapes.items():
    n = 1
    while len(mk(n)) < 1_000_000:
        n *= 2
    lo, hi = n // 2, n
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if len(mk(mid)) < 1_000_000:
            lo = mid
        else:
            hi = mid
    s = mk(lo)
    t = time.perf_counter()
    try:
        Descriptor.from_string(s)
        r = "ok"
    except Exception as e:
        r = type(e).__name__ + ": " + str(e)[:50]
    print("%-16s n=%d len=%d %.2fs %s" % (name, lo, len(s), time.perf_counter() - t, r))
s = shapes["tr leaves xonly"](15000)
cProfile.run("Descriptor.from_string(s)", "/tmp/prof.out")
pstats.Stats("/tmp/prof.out").sort_stats("tottime").print_stats(12)
