import json
from binascii import unhexlify, hexlify
from embit import ec
from embit.util import secp256k1
from embit.script import Script, p2tr
from embit.networks import NETWORKS
from embit.transaction import Transaction
from embit.descriptor.taptree import TapLeaf, TapTree

V = json.load(
    open(
        "hardening-notes/embit-vectors/dl/bitcoin-bips/bip-0341-wallet-test-vectors.json"
    )
)
h = lambda b: hexlify(b).decode()


class RawLeaf(TapLeaf):
    def __init__(self, script, version):
        self.miniscript = None
        self.script = script
        self.version = version

    def serialize(self):
        return bytes([self.version]) + Script(self.script).serialize()

    @property
    def keys(self):
        return []


def tree(node):
    if node is None:
        return None
    if isinstance(node, dict):
        return TapTree(RawLeaf(unhexlify(node["script"]), node["leafVersion"]))
    left, right = node
    return TapTree((tree(left), tree(right)))


for i, case in enumerate(V["scriptPubKey"]):
    g, im, ex = case["given"], case["intermediary"], case["expected"]
    internal = ec.PublicKey.from_xonly(unhexlify(g["internalPubkey"]))
    t = tree(g["scriptTree"])
    merkle = t.tweak() if t else b""
    r = []
    r.append(
        "merkle "
        + (
            "ok"
            if (im["merkleRoot"] is None and merkle == b"")
            or (im["merkleRoot"] and h(merkle) == im["merkleRoot"])
            else "MISMATCH"
        )
    )
    r.append(
        "tweaked "
        + (
            "ok"
            if h(internal.taproot_tweak(merkle).xonly()) == im["tweakedPubkey"]
            else "MISMATCH"
        )
    )
    spk = p2tr(internal, t)
    r.append("spk " + ("ok" if h(spk.data) == ex["scriptPubKey"] else "MISMATCH"))
    r.append(
        "addr "
        + ("ok" if spk.address(NETWORKS["main"]) == ex["bip350Address"] else "MISMATCH")
    )
    print("spk", i, r)

kp = V["keyPathSpending"][0]
tx = Transaction.parse(unhexlify(kp["given"]["rawUnsignedTx"]))
spks = [Script(unhexlify(u["scriptPubKey"])) for u in kp["given"]["utxosSpent"]]
vals = [u["amountSats"] for u in kp["given"]["utxosSpent"]]
for inp in kp["inputSpending"]:
    g, im, ex = inp["given"], inp["intermediary"], inp["expected"]
    priv = ec.PrivateKey(unhexlify(g["internalPrivkey"]))
    merkle = unhexlify(g["merkleRoot"]) if g["merkleRoot"] else b""
    tw = priv.taproot_tweak(merkle)
    r = ["pub " + ("ok" if h(priv.xonly()) == im["internalPubkey"] else "MISMATCH")]
    r.append(
        "twpriv "
        + (
            "ok"
            if h(tw.secret) == im["tweakedPrivkey"]
            else "MISMATCH %s" % h(tw.secret)
        )
    )
    sh = tx.sighash_taproot(g["txinIndex"], spks, vals, sighash=g["hashType"])
    r.append("sighash " + ("ok" if h(sh) == im["sigHash"] else "MISMATCH"))
    sig = unhexlify(ex["witness"][0])
    r.append("verify " + str(tw.schnorr_verify(ec.SchnorrSig(sig[:64]), sh)))
    r.append(
        "hashtype "
        + (
            "ok"
            if (len(sig) == 64 and g["hashType"] == 0)
            or (len(sig) == 65 and sig[64] == g["hashType"])
            else "MISMATCH"
        )
    )
    s0 = secp256k1.schnorrsig_sign(sh, tw.secret, None, bytes(32))
    r.append("sign-zero-aux " + ("ok" if s0 == sig[:64] else "differs"))
    print("kp", g["txinIndex"], g["hashType"], r)
signed = unhexlify(kp["auxiliary"]["fullySignedTx"])
st = Transaction.parse(signed)
print(
    "fullySignedTx roundtrip",
    st.serialize() == signed,
    "txid same",
    st.txid() == tx.txid(),
)
