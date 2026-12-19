"""S8: for each shape of miniscript, the deepest descriptor the parser accepts
(MAX_MINISCRIPT_DEPTH), then str(), len(), compile(), keys and script_pubkey()
on it. Every operation should work on both stacks; before S8 changed
len_args() in 2d989e9, len() of the and_v chains overflowed the 32 KB one.

cd /tmp && MICROPYPATH=<tree>/src \\
    <repo>/hardening-notes/embit-hardening/mp112/bin/micropython-32k mp_maxdepth.py
"""

from embit.descriptor import Descriptor

K = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
shapes = (
    ("and_v", lambda n: "wsh(%s)" % ("and_v(v:older(1)," * n + "older(1)" + ")" * n)),
    ("or_i", lambda n: "wsh(%s)" % ("or_i(0," * n + "pk(02%s)" % K + ")" * n)),
    ("n:", lambda n: "wsh(%s:pk(02%s))" % ("n" * n, K)),
    ("j:", lambda n: "wsh(%s:pk(02%s))" % ("j" * n, K)),
    ("l:", lambda n: "wsh(%s:pk(02%s))" % ("l" * n, K)),
    ("u:", lambda n: "wsh(%s:pk(02%s))" % ("u" * n, K)),
    (
        "tr and_v",
        lambda n: "tr(%s,%s)" % (K, "and_v(v:older(1)," * n + "pk(%s)" % K + ")" * n),
    ),
)
for name, mk in shapes:
    best = None
    for n in range(1, 40):
        try:
            Descriptor.from_string(mk(n))
            best = n
        except Exception:
            break
    done = []
    try:
        d = Descriptor.from_string(mk(best))
        done.append("parse")
        str(d)
        done.append("str")
        m = d.taptree.tree.miniscript if d.taproot else d.miniscript
        len(m)
        done.append("len")
        m.compile()
        done.append("compile")
        done.append("keys %d" % len(d.keys))
        d.script_pubkey()
        done.append("spk")
    except Exception as e:
        done.append(repr(e)[:45])
    print("%-9s max %2s %s" % (name, best, " ".join(done)))
