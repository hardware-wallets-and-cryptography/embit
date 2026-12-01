import sys, random, pickle

sys.path.insert(0, sys.argv[1])
from embit import ec

P = 2**256 - 2**32 - 977
rng = random.Random(1)
cases = []
for _ in range(2000):
    k = ec.PrivateKey(rng.getrandbits(256).to_bytes(32, "big"))
    cases += [k.get_public_key().sec(), k.get_public_key().sec(compressed=False)]
for _ in range(16000):
    x = rng.choice(
        [
            rng.getrandbits(256),
            P - rng.getrandbits(40),
            P + rng.getrandbits(32),
            2**256 - 1 - rng.getrandbits(32),
            rng.getrandbits(40),
        ]
    )
    x %= 2**256
    if rng.random() < 0.5:
        cases.append(bytes([rng.choice((2, 3))]) + x.to_bytes(32, "big"))
    else:
        y = (
            rng.choice(
                [rng.getrandbits(256), P + rng.getrandbits(32), rng.getrandbits(40)]
            )
            % 2**256
        )
        cases.append(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"))
out = []
for c in cases:
    try:
        out.append(ec.PublicKey.parse(c).sec(compressed=len(c) == 33).hex())
    except Exception as e:
        out.append("ERR " + type(e).__name__)
pickle.dump((cases, out), open(sys.argv[2], "wb"))
