"""S5 (M5): every fragment and wrapper, exactness of the running count."""

import sys
from io import BytesIO

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "")
sys.argv[1:] = []
exec(
    open(__file__.replace("size_fragments.py", "size_exact.py"))
    .read()
    .split("descs = list(")[0]
)
from embit import ec

K = ec.PrivateKey(bytes([7]) * 32).get_public_key().sec().hex()
X = K[2:]
H32, H20 = "ab" * 32, "cd" * 20
keys = lambda n, k=K: ",".join([k] * n)
wsh = [
    "pk(K)",
    "pkh(K)",
    "c:pk_k(K)",
    "c:pk_h(K)",
    "older(1)",
    "older(16)",
    "older(17)",
    "older(65535)",
    "after(500000)",
    "after(2147483647)",
    "sha256(H32)",
    "hash256(H32)",
    "ripemd160(H20)",
    "hash160(H20)",
    "andor(pk(K),pk(K),pk(K))",
    "and_v(v:pk(K),pk(K))",
    "and_v(v:older(1),pk(K))",
    "and_b(pk(K),s:pk(K))",
    "and_n(pk(K),pk(K))",
    "or_b(pk(K),s:pk(K))",
    "t:or_c(pk(K),v:pk(K))",
    "or_d(pk(K),pk(K))",
    "or_i(pk(K),pk(K))",
    "or_i(0,pk(K))",
    "andor(pk(K),1,0)",
    "thresh(2,pk(K),s:pk(K),a:pk(K))",
    "thresh(17,%s)" % ",".join(["pk(K)"] + ["s:pk(K)"] * 16),
    "multi(2,%s)" % keys(3),
    "multi(17,%s)" % keys(17),
    "multi(1,%s)" % keys(20),
    "sortedmulti(2,%s)" % keys(3),
    "and_b(pk(K),a:pk(K))",
    "dv:older(1)",
    "and_b(pk(K),adv:older(1))",
    "j:pk(K)",
    "n:pk(K)",
    "l:pk(K)",
    "u:pk(K)",
    "tv:pk(K)",
    "tv:older(1)",
    "tv:sha256(H32)",
    "tv:multi(1,K)",
    "tv:thresh(1,pk(K))",
    "and_v(v:or_i(pk(K),pk(K)),1)",
    "and_v(vc:pk_k(K),1)",
    "and_v(v:pkh(K),1)",
]
tap = [
    "pk(X)",
    "multi_a(2,%s)" % keys(3, X),
    "sortedmulti_a(1,%s)" % keys(17, X),
    "and_v(v:pk(X),pk(X))",
    "and_v(v:multi_a(1,X),1)",
    "dv:older(1)",
    "or_d(pk(X),pk(X))",
]
n = bad = 0
for items, taproot in ((wsh, False), (tap, True)):
    for t in items:
        t = t.replace("H32", H32).replace("H20", H20).replace("K", K).replace("X", X)
        size = M._ScriptSize()
        ms = M.Miniscript.read_from(BytesIO(t.encode()), taproot=taproot, size=size)
        ms.verify()
        compiled = len(ms.compile())
        n += 1
        if size.size != compiled - left_out(ms):
            bad += 1
            print("MISMATCH", taproot, size.size, compiled, left_out(ms), t[:80])
print(n, "fragments checked,", bad, "mismatches")
