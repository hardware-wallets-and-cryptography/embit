"""S5: transaction and Liquid transaction mutants through one tree.
Usage: tx_mutants.py gen N | tx_mutants.py eval <src> <out>"""

import sys, random, pickle, unittest

if sys.argv[1] == "gen":
    sys.path.insert(0, "tests")
    from tests import test_fuzz as tf

    out = {}
    for name in ("transaction", "ltransaction"):
        mutate, parse, check, corpus = tf.TARGETS[name]()
        rng = random.Random(4242)
        out[name] = list(corpus) + [
            mutate(rng, corpus[i % len(corpus)], corpus)
            for i in range(int(sys.argv[2]))
        ]
    pickle.dump(out, open("hardening-notes/embit-hardening/s5/tx_mutants.pkl", "wb"))
    print({k: len(v) for k, v in out.items()})
else:
    sys.path.insert(0, sys.argv[2])
    from io import BytesIO
    from embit.transaction import Transaction
    from embit.liquid.transaction import LTransaction

    muts = pickle.load(open("hardening-notes/embit-hardening/s5/tx_mutants.pkl", "rb"))
    res = []
    for name, cls in (("transaction", Transaction), ("ltransaction", LTransaction)):
        for m in muts[name]:
            try:
                r = "ok " + cls.parse(m).serialize().hex()[:24]
            except Exception as e:
                r = "ERR %s %s" % (type(e).__name__, str(e)[:40])
            try:
                v = "vout ok %s" % cls.read_vout(BytesIO(m), 0)[1].hex()[:12]
            except Exception as e:
                v = "vout ERR %s %s" % (type(e).__name__, str(e)[:40])
            res.append("%s | %s | %s" % (name, r, v))
    open(sys.argv[3], "w").write("\n".join(res))
