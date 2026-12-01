from embit import ec

G = ec.PrivateKey(bytes([1]) * 32).get_public_key().sec(compressed=False)
for tag in (4, 6, 7):
    try:
        k = ec.PublicKey.parse(bytes([tag]) + G[1:])
        print("tag %02x ACCEPTED -> %s" % (tag, k.sec(compressed=False)[:1].hex()))
    except Exception as e:
        print("tag %02x rejected %s" % (tag, type(e).__name__))
