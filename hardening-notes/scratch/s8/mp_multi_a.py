"""S8: how many keys a multi_a() descriptor can have on MicroPython 1.12 (2 MB
heap): parse it, then script_pubkey(), str() and compile(). Each key leaves
garbage between small live objects, so the heap fragments and the compiled
script (34 bytes a key) finds no contiguous block: master parses 858 keys but
fails in str() from about 200 and in script_pubkey() from about 290; since
84a4aec parsing compiles the leaf, so it fails from about 290 too.

cd /tmp && MICROPYPATH=<tree>/src \\
    <repo>/hardening-notes/embit-hardening/mp112/bin/micropython mp_multi_a.py 290

It takes several counts, but run one per process for a clean heap.
"""

import sys

from embit.descriptor import Descriptor

X = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
for n in [int(a) for a in sys.argv[1:]]:
    done = []
    try:
        d = Descriptor.from_string("tr(%s,multi_a(1,%s))" % (X, ",".join([X] * n)))
        done.append("parse")
        d.script_pubkey()
        done.append("script_pubkey")
        str(d)
        done.append("str")
        d.taptree.tree.miniscript.compile()
        done.append("compile")
    except Exception as e:
        done.append(repr(e))
    d = None
    print(n, done)
