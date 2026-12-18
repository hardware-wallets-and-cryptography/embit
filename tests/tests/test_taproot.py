from unittest import TestCase
from embit.bip32 import HDKey
from embit.networks import NETWORKS
from embit.script import Script, p2tr, p2wpkh, address_to_scriptpubkey
from embit.descriptor import Descriptor
from embit.psbt import (
    CompressMode,
    DerivationPath,
    InputScope,
    OutputScope,
    PSBT,
    PSBTError,
)
from embit.psbtview import PSBTView
from embit.ec import PrivateKey, SchnorrSig, PublicKey
from embit.hashes import tagged_hash
from embit.transaction import (
    SIGHASH,
    Transaction,
    TransactionError,
    TransactionInput,
    TransactionOutput,
)
from io import BytesIO
from binascii import unhexlify
from .test_psbt import _fee_attack_fixture
from .test_psbt_versions import key_value


def _witness_only_fixture(types=("p2tr", "p2tr")):
    """Two synthetic 1 BTC inputs carrying only witness_utxo; no real funds.

    The output leaves a 99,990,000 sat fee, so understating one input to
    20,000 sat makes the fee look like 10,000 sat.
    """
    keys = [PrivateKey(bytes([i + 1]) * 32) for i in range(2)]
    scripts = [
        p2tr(key.get_public_key()) if kind == "p2tr" else p2wpkh(key.get_public_key())
        for key, kind in zip(keys, types)
    ]
    previous = [
        Transaction(
            vin=[TransactionInput(bytes([i + 1]) * 32, 0)],
            vout=[TransactionOutput(100_000_000, scripts[i])],
        )
        for i in range(2)
    ]
    psbt = PSBT(
        Transaction(
            vin=[TransactionInput(tx.txid(), 0) for tx in previous],
            vout=[TransactionOutput(100_010_000, p2wpkh(keys[0].get_public_key()))],
        )
    )
    for inp, tx in zip(psbt.inputs, previous):
        inp.witness_utxo = tx.vout[0]
    return keys, previous, PSBT.parse(psbt.serialize())


def _keypath_sig_valid(honest, i, witness):
    """Check a key-path signature against the honest PSBT's data."""
    pub = PublicKey.from_xonly(honest.inputs[i].utxo.script_pubkey.data[2:])
    sig = SchnorrSig.parse(witness.items[0])
    return pub.schnorr_verify(sig, honest.sighash(i, sighash=SIGHASH.DEFAULT))


class _ChangingStorageView(PSBTView):
    """Mutable storage: serves 20,000 sat for one input until switched back."""

    understated = None  # index of the input served with a false amount

    def input(self, i, compress=None):
        inp = super().input(i, compress=compress)
        if i == self.understated:
            inp.witness_utxo.value = 20_000
        return inp


def _shown_fee_then_honest(raw, target):
    """A view whose fee() understates `target`; later reads are honest."""
    view = _ChangingStorageView.view(BytesIO(raw))
    view.understated = target
    fee = view.fee()
    view.understated = None
    return view, fee


def _released_witnesses(sig_stream):
    """Key-path witnesses written to a PSBTView signature stream."""
    data = sig_stream.getvalue()
    stream = BytesIO(data)
    witnesses = []
    while stream.seek(0, 1) < len(data):
        scope = InputScope.read_from(stream)
        if scope.final_scriptwitness is not None:
            witnesses.append(scope.final_scriptwitness)
    return witnesses


KEY = "tprv8ZgxMBicQKsPf27gmh4DbQqN2K6xnXA7m7AeceqQVGkRYny3X49sgcufzbJcq4k5eaGZDMijccdDzvQga2Saqd78dKqN52QwLyqgY8apX3j"
ROOT = HDKey.from_string(KEY)
NET = NETWORKS["regtest"]

# tx without derivations. inp0 should be signed with addr0, inp1 with addr1
# TODO: Update to a test vector that includes `PSBT_IN_TAP_BIP32_DERIVATION`
# and test with full signing flow.
B64PSBT = "cHNidP8BAKYCAAAAAsBlMEaxkJwNZ6V+BZ06bKIb5q2CpF9sHDDj0/eJfzA1AAAAAAD+////kqnvuD+I8rLf8eELSAqvqBiEy5+IpOKpn/acu+gs0E8BAAAAAP7///8CAA4nBwAAAAAWABStYQVCeoRPwINTcqOPmDkTReYZVbjCyQEAAAAAIlEgDTyyEUjN1Oyxc6Z5xifyM3Kamy+Hrt0UdV86CeDMvf8AAAAAAAEAfQIAAAABRL1RocN1LnP4aONGuWFAJm0+Hej0SWAqlSlJ9caTP/gBAAAAAP7///8CAOH1BQAAAAAiUSBCFZNDTJDvmyVvyzL/thnwUyHGSdn0HDwInUIk/SHzmc4uGh4BAAAAFgAU1ZjhFjq1hmtoVb2+6O7jHrtqYsDLAAAAAQErAOH1BQAAAAAiUSBCFZNDTJDvmyVvyzL/thnwUyHGSdn0HDwInUIk/SHzmQABAH0CAAAAAcBlMEaxkJwNZ6V+BZ06bKIb5q2CpF9sHDDj0/eJfzA1AQAAAAD+////ArU9HxsBAAAAFgAUOGUymdaBcR3nQVoZ804qGf9H9iKA8PoCAAAAACJRIDrGIL80dDh9Y5xIBek776O9xpVrAtiuyiy8HXZSuTUZzAAAAAEBK4Dw+gIAAAAAIlEgOsYgvzR0OH1jnEgF6Tvvo73GlWsC2K7KLLwddlK5NRkAAAA="
B64SIGNED = "cHNidP8BAKYCAAAAAsBlMEaxkJwNZ6V+BZ06bKIb5q2CpF9sHDDj0/eJfzA1AAAAAAD+////kqnvuD+I8rLf8eELSAqvqBiEy5+IpOKpn/acu+gs0E8BAAAAAP7///8CAA4nBwAAAAAWABStYQVCeoRPwINTcqOPmDkTReYZVbjCyQEAAAAAIlEgDTyyEUjN1Oyxc6Z5xifyM3Kamy+Hrt0UdV86CeDMvf8AAAAAAAEAfQIAAAABRL1RocN1LnP4aONGuWFAJm0+Hej0SWAqlSlJ9caTP/gBAAAAAP7///8CAOH1BQAAAAAiUSBCFZNDTJDvmyVvyzL/thnwUyHGSdn0HDwInUIk/SHzmc4uGh4BAAAAFgAU1ZjhFjq1hmtoVb2+6O7jHrtqYsDLAAAAAQErAOH1BQAAAAAiUSBCFZNDTJDvmyVvyzL/thnwUyHGSdn0HDwInUIk/SHzmQEIQwFBApOkiV6PkijNENaddILURidJhTlnK3EnYT1zPnksBel0HHz4TyPDhF3VJA0RG480dr0yAy1l1agcbyZFKduv9QEAAQB9AgAAAAHAZTBGsZCcDWelfgWdOmyiG+atgqRfbBww49P3iX8wNQEAAAAA/v///wK1PR8bAQAAABYAFDhlMpnWgXEd50FaGfNOKhn/R/YigPD6AgAAAAAiUSA6xiC/NHQ4fWOcSAXpO++jvcaVawLYrsosvB12Urk1GcwAAAABASuA8PoCAAAAACJRIDrGIL80dDh9Y5xIBek776O9xpVrAtiuyiy8HXZSuTUZAQhDAUGRfNtYnHLUoAOM57UwVvcuqe0bUAiaO5PAnxp0AcyqdrV3d4Q8303FOCNp8SUDlbTs2idGiNqa+TCaUVQC6AmdAQAAAA=="

DERIVED_ADDRESSES = [
    "bcrt1pgg2exs6vjrhekft0eve0ldse7pfjr3jfm86pc0qgn4pzflfp7wvsc0kwqa",
    "bcrt1p8trzp0e5wsu86cuufqz7jwl05w7ud9ttqtv2aj3vhswhv54ex5vschn0cd",
    "bcrt1pvlk0rphxu63lj8rvp56r5984l68zmsl0hwxuusp2tgc3v23amxfqgk77mr",
    "bcrt1pxm8encfk3a2wukzj3766gqj78sppaqvjg4e403fx0f0zms4p0nasv3vvkn",
    "bcrt1pdq8ruhpcl0cfnwe4gwt4l5a44dmlmyw2jd2wynr5zkjdm9f6plwqrrzax3",
    "bcrt1pa92ls6t4msgucze8namtyzjxd4ttxaarpf7xxzxm9t0wya0aqyms972s7j",
    "bcrt1p2828a3nqsu5rsh4m0h0ymz4wunkldzwgv58zqzj4spxnxd09ql8sgjekvh",
    "bcrt1pkchswx6ygzf6rnn6wrxr8xqcmdjvw3nl0xcfxah0264uad8mkfjs7ze9ue",
    "bcrt1p35etfrlwmp0g4ycgvuz6qrc33zq66mq7yeuar0pawh68lae9nxps5kq5n5",
    "bcrt1pcwdyaf529a9qh38c2yttxxu2lgkwa2jpqt9rc259avqlxpf9d8hqmhxq26",
    "bcrt1p5s4g6v365uu54hsz6cvkn4l45fds2p6nw55ucnskhaz3kars0x2qnpef89",
]

# Test vector(s) from BIP-371:
# Case: PSBT with one P2TR key only input with internal key and its derivation path (includes `PSBT_IN_TAP_BIP32_DERIVATION` and `PSBT_IN_TAP_INTERNAL_KEY`)
TAPROOT_01 = "70736274ff010052020000000127744ababf3027fe0d6cf23a96eee2efb188ef52301954585883e69b6624b2420000000000ffffffff0148e6052a01000000160014768e1eeb4cf420866033f80aceff0f9720744969000000000001012b00f2052a010000002251205a2c2cf5b52cf31f83ad2e8da63ff03183ecd8f609c7510ae8a48e03910a07572116fe349064c98d6e2a853fa3c9b12bd8b304a19c195c60efa7ee2393046d3fa2321900772b2da75600008001000080000000800100000000000000011720fe349064c98d6e2a853fa3c9b12bd8b304a19c195c60efa7ee2393046d3fa232002202036b772a6db74d8753c98a827958de6c78ab3312109f37d3e0304484242ece73d818772b2da7540000800100008000000080000000000000000000"

# Test vectors generated from master branch of Bitcoin Core
KEY_A = HDKey.from_string(
    "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"
)
# psbt with taproot derivations
TAP_PSBTS = [
    # tr(A)
    "cHNidP8BAH0CAAAAAcvX2qbTVRs2ba+B8Jxem6oHsheRltrKWpdsT8EpTnBtAQAAAAD9////AvJJXQUAAAAAIlEgdeZfiD3lhycx2Y6ob18IYvCSOdDpsA9J9ZIGnBhNAqKAlpgAAAAAABYAFHAkanlSWSwxrcCwYWjATxOt1uVpAAAAAAABASsA4fUFAAAAACJRIDuCsrKpGFMV2m+A2l8G0EQNil4UV/qTOHwtkZyG7IeGIRZVNVyoPJc/HZfODjhDyF14kFrxa03FMbxIjlchLSMBFhkAc8XaClYAAIABAACAAAAAgAAAAAAAAAAAARcgVTVcqDyXPx2Xzg44Q8hdeJBa8WtNxTG8SI5XIS0jARYAAQUgIOuQUAaLATvePSBNtZrF2yoceKiqJQc/vy561J0FFcYBBgAhByDrkFAGiwE73j0gTbWaxdsqHHioqiUHP78uetSdBRXGGQBzxdoKVgAAgAEAAIAAAACAAQAAAAEAAAAAAA==",
    # tr(A,{{pk(B),pk(C)},pk(D)})
    "cHNidP8BAH0CAAAAAUAaxszo/duEBuHMtAC7DT2fNdfsnS4wy8vF3hAB/UlJAAAAAAD9////AoCWmAAAAAAAFgAUcCRqeVJZLDGtwLBhaMBPE63W5WnySV0FAAAAACJRIBrRhQ5SjnkT5tE70JEBxp9xkb4uBIHRIzkxac7HP5ZTAAAAAAABASsA4fUFAAAAACJRIFKH/tGO0Q0s2Smklua645o2AiaKUkBJnG3YDvfOcbbVQhXBVTVcqDyXPx2Xzg44Q8hdeJBa8WtNxTG8SI5XIS0jARZUoQdnQp/8bMLMLulMq6QGi4+kememhbEVYTvrM2DmDyMgBB+2r5b0+qaabbiKXfGsCCZ/X5i6EoOa82ErtH5BigCswGIVwVU1XKg8lz8dl84OOEPIXXiQWvFrTcUxvEiOVyEtIwEWFGi48vIp9D+FdjTmg1ubdkSHIVzdfVMACq33siHM79pMxC/7Yq3dbpesX7UJSDHq71fmbAYALaDQdod4fu5JsSMgBgozO1jxe6uPd2hvHYlLTaKei2UIjBpBGIJfyCL/os6swGIVwVU1XKg8lz8dl84OOEPIXXiQWvFrTcUxvEiOVyEtIwEWMbziDCAn/bPsPqCxK0QUbVF34xa8bETwhZ1jFzu+SvNMxC/7Yq3dbpesX7UJSDHq71fmbAYALaDQdod4fu5JsSMgtpzeELVS/INwpBPZEQhNBIUStilyPL6A7W14NH4UZeSswCEWBB+2r5b0+qaabbiKXfGsCCZ/X5i6EoOa82ErtH5BigA5AUzEL/tird1ul6xftQlIMervV+ZsBgAtoNB2h3h+7kmxAgjLd1YAAIABAACAAAAAgAAAAAAAAAAAIRYGCjM7WPF7q493aG8diUtNop6LZQiMGkEYgl/IIv+izjkBMbziDCAn/bPsPqCxK0QUbVF34xa8bETwhZ1jFzu+SvNH/BuhVgAAgAEAAIAAAACAAAAAAAAAAAAhFlU1XKg8lz8dl84OOEPIXXiQWvFrTcUxvEiOVyEtIwEWGQBzxdoKVgAAgAEAAIAAAACAAAAAAAAAAAAhFrac3hC1UvyDcKQT2REITQSFErYpcjy+gO1teDR+FGXkOQEUaLjy8in0P4V2NOaDW5t2RIchXN19UwAKrfeyIczv2vt8HxFWAACAAQAAgAAAAIAAAAAAAAAAAAEXIFU1XKg8lz8dl84OOEPIXXiQWvFrTcUxvEiOVyEtIwEWARggyx1Uf/jQ00tM3UjsFjZveDZgMfHHVAqzX2EeP2HYuVgAAAEFICDrkFAGiwE73j0gTbWaxdsqHHioqiUHP78uetSdBRXGAQZvAcAiIBzPJ1Xc+LktQvZ2DfUHF8ZjLstb2yy8knw6sWGa6npzrALAIiB7XX2FRbhtQQ1OMFHZrKQJgm9Uy11VIkks1y6DlEvafqwCwCIg0OVDwS5pv86EQus8QaNW31/onw7JQJ1aEgD4mu/9Iv2sIQcczydV3Pi5LUL2dg31BxfGYy7LW9ssvJJ8OrFhmup6czkBf88QfvUR3XwjmSYdA3uHV+ve/BhYs0/r70731kheDW8CCMt3VgAAgAEAAIAAAACAAQAAAAEAAAAhByDrkFAGiwE73j0gTbWaxdsqHHioqiUHP78uetSdBRXGGQBzxdoKVgAAgAEAAIAAAACAAQAAAAEAAAAhB3tdfYVFuG1BDU4wUdmspAmCb1TLXVUiSSzXLoOUS9p+OQGzJ3RT0eho23a5cca/2jX8AETEICnTMTP12ajR30czFEf8G6FWAACAAQAAgAAAAIABAAAAAQAAACEH0OVDwS5pv86EQus8QaNW31/onw7JQJ1aEgD4mu/9Iv05ATfGpiWBWMHLfN4FazQuz2SBvTDiVWvd3kqLsLZGpyDW+3wfEVYAAIABAACAAAAAgAEAAAABAAAAAA==",
]
TAP_SIGS = [
    (
        unhexlify(
            "6f7f1255071fb5a103b5a4d3e5e295d19e9701e58fa1c457e92733c53ed16804f1036c90f30f6c4753a884c2be8b7d4a7c30a2a86dbfb0e8010bdf7064fd70f7"
        ),  # sig of keyA
    ),
    (
        unhexlify(
            "0574a2735988c4c8bd866ac546ae3f8a29f19a9596742892638c53f3b593269975135f0c58b2db945723e109db4111f6789e2abd37d2de82e94b8af47de63bda"
        ),  # A
    ),
]
# tr(A,{pk(B),and_v(v:pk(C),pk(D))})
TAPTREE_PSBT = "cHNidP8BAH0CAAAAAeIMcyOBWNnbIqmCIqa0QL9JAwsaDV4HT6+Xv4wJjL17AAAAAAD9////AoCWmAAAAAAAFgAUvSBc5eYHgqHxk7upi3kv5gA/1O3ySV0FAAAAACJRIGNAxXuNUt0BJ6ByFOx9/al93vWen39D6Af7ss1QjlwKAAAAAAABASsA4fUFAAAAACJRIHC7J82blWTnJH9Nl/qeHS97m2KxuBv3L2g58EhgndRRQhXBfy5RDYbr51o4fyQYpNrWWE20ga8PKn5tEtuU8YRHEvhnBFg9xpf/3wPhiU5hrocTD1m9uX9M4MVKhILWLawC70UgUEM1JJofA2CVc9wW77clA2DWZfBnpHMi6GWAVIiEvz2tIK6FHC9E+O2EZBy/b2qVNwJHDf4+QsYN5obNcIcKAP18rMBCFcF/LlENhuvnWjh/JBik2tZYTbSBrw8qfm0S25TxhEcS+J35N4fUhRXmtCF4ZSZhqoN56GqlIBK0Gj/iYJQTJDRCIyBziRZlLMwPXQz69ZgIm6VuAY8hTHxOJrwUh+1pDTGcDazAIRZQQzUkmh8DYJVz3BbvtyUDYNZl8GekcyLoZYBUiIS/PS0Bnfk3h9SFFea0IXhlJmGqg3noaqUgErQaP+JglBMkNELPWtqTAAAAAAAAAAAhFnOJFmUszA9dDPr1mAibpW4BjyFMfE4mvBSH7WkNMZwNLQFnBFg9xpf/3wPhiU5hrocTD1m9uX9M4MVKhILWLawC78xSxyIAAAAAAAAAACEWfy5RDYbr51o4fyQYpNrWWE20ga8PKn5tEtuU8YRHEvgNAHNc6iAAAAAAAAAAACEWroUcL0T47YRkHL9vapU3AkcN/j5Cxg3mhs1whwoA/XwtAZ35N4fUhRXmtCF4ZSZhqoN56GqlIBK0Gj/iYJQTJDRCDAm+LgAAAAAAAAAAARcgfy5RDYbr51o4fyQYpNrWWE20ga8PKn5tEtuU8YRHEvgBGCCUd6Gt2gcmsS/p11C8qpWk79PycyZyAFfM9UNU20W7+wAAAQUg+Du+Rd0qJvYodMsO7j4IVEu8ULoV8jbI1xSbhvot3JEBBmwBwEQgSo5aG71puZDqSiCzIG8zB0pxRZ/Wwkomtl/qpfij37GtIOZJwZtZajmvPLeCviLhGhtqGqLhbezFzxyiqQ9rMrwarAHAIiCKbSCtGMYmKiLS7Ts2At4JPCw1D068SEAP4iuSS1r6pKwhB0qOWhu9abmQ6kogsyBvMwdKcUWf1sJKJrZf6qX4o9+xLQFy0Iqb4ksGrxmHa6MqKmavcuGFR40PfYWk3m4jZLMIHc9a2pMBAAAAAAAAACEHim0grRjGJioi0u07NgLeCTwsNQ9OvEhAD+Irkkta+qQtAd4SDZI0Q0pda4MXoWhUUigZ4oroff9guQq9Mb0CBc4yzFLHIgEAAAAAAAAAIQfmScGbWWo5rzy3gr4i4Robahqi4W3sxc8coqkPazK8Gi0BctCKm+JLBq8Zh2ujKipmr3LhhUeND32FpN5uI2SzCB0MCb4uAQAAAAAAAAAhB/g7vkXdKib2KHTLDu4+CFRLvFC6FfI2yNcUm4b6LdyRDQBzXOogAQAAAAAAAAAA"

TAPTREE_KEYS = [
    HDKey.from_string(k)
    for k in [
        "tprv8ZgxMBicQKsPdiNEPCogjnPGeK4zgUpZGGEP2k2hhiANSpPuUWGVWb6WCQhjSPDn7Nz2u9kq9U1Z1bz6ZVpYL4w3kudYESRMrTprfKzzNyd",
        "tprv8ZgxMBicQKsPeDCydL6eDyVohN3tLNU4MWrrFBmKkSHUE46mWUQ6YzLAmW57JPiofGLkW2ZCPbtC4NtoKBGWDG9cJhx6d9UhuJdUbFbD36w",
        "tprv8ZgxMBicQKsPeYcQMuAVda55CQtNHjWQmA33U9XXxPwpnxGHWSe9xoqmJRj4p1AJ8eXDDt82U4vJuvGETigWHYobjXCxpdCqRDsrqdUEpSt",
        "tprv8ZgxMBicQKsPdabEfXZrBoDe7V2gmahYeASskjJCrpNLoeLuaDq6kzVXbceiQQAoacFDsB7oeek1XinDZy73A6N56z1mKFJv2o7f6EA8Vhn",
    ]
]
TAPTREE_SIGS = [
    unhexlify(
        "fd2877b89797991d0e237f466a917a5300944f6fb1453b576763ef76e5d1140816d4ec923b36975b859cb744a85286cd0d15a6f7c0ed15f9d03852c7716b3207"
    ),  # internal
    unhexlify(
        "5fd88ed2ce431b003ce2b0e233a3b7870514b130e700b612a4d86fedeb603657ac88e2f4f290ee7ed16e23f6d27f717a5447acdbea5e72d16497a29a4ea46ca6"
    ),  # keyA
    unhexlify(
        "fe9f994315faa9caab4e41d78b0200ca19fd3c735ce7d88e879b0da0b7e1f4dd31f877b6529700f463670f1a6f6ea217f6dfc596cf8c55e78b42b70e3491aac3"
    ),  # keyB
    unhexlify(
        "d09a024358e7f609a0c3dfb94ac852c3f20859784f18911b5ec4cbc8c5ebf4a3642254519b47368fa1b2df75e10c56b77e7f9f34157335c2bc814106e544077c"
    ),  # keyC
]


class TaprootTest(TestCase):
    def test_script(self):
        for i, addr in enumerate(DERIVED_ADDRESSES):
            prv = ROOT.derive([0, i])
            pub = prv.to_public()
            sc = p2tr(pub)
            self.assertEqual(sc.address(NET), addr)
            self.assertEqual(address_to_scriptpubkey(addr), sc)

    def test_tweak(self):
        for i in range(10):
            prv = ROOT.child(i)
            pub = prv.to_public()
            tprv = prv.taproot_tweak(b"")
            tpub = pub.taproot_tweak(b"")
            self.assertEqual(tprv.sec(), tpub.sec())

    def test_descriptor(self):
        descstr = "tr(%s/0/*)" % ROOT.to_public()
        desc = Descriptor.from_string(descstr)
        self.assertTrue(desc.is_taproot)
        self.assertEqual(str(desc), descstr)
        for i, expected in enumerate(DERIVED_ADDRESSES):
            d = desc.derive(i)
            addr = d.address(NET)
            self.assertEqual(addr, expected)
            self.assertEqual(d.script_pubkey(), address_to_scriptpubkey(expected))

    def test_invalid(self):
        with self.assertRaises(Exception):
            Descriptor.from_string("wsh(tr(%s/0/*))" % ROOT)
        with self.assertRaises(Exception):
            Descriptor.from_string("sh(tr(%s/0/*))" % ROOT)
        # x-only is only allowed in tr
        Descriptor.from_string(
            "tr(b4ca2da5380d9aeb5ca67e4f18c487ae9b668748517e12b788496f63765e2efa)"
        )
        with self.assertRaises(Exception):
            Descriptor.from_string(
                "wpkh(b4ca2da5380d9aeb5ca67e4f18c487ae9b668748517e12b788496f63765e2efa)"
            )

    def test_sign_verify(self):
        unsigned = PSBT.from_string(B64PSBT)
        signed = PSBT.from_string(B64SIGNED)
        tx = unsigned.tx
        values = [inp.utxo.value for inp in unsigned.inputs]
        scripts = [inp.utxo.script_pubkey for inp in unsigned.inputs]
        for i, inp in enumerate(signed.inputs):
            wit = inp.final_scriptwitness.items[0]
            sig = SchnorrSig.parse(wit[:64])
            if len(wit) == 65:
                sighash = wit[64]
            else:
                sighash = SIGHASH.DEFAULT
            hsh = tx.sighash_taproot(
                i, script_pubkeys=scripts, values=values, sighash=sighash
            )
            pub = PublicKey.from_xonly(inp.utxo.script_pubkey.data[2:])
            self.assertTrue(pub.schnorr_verify(sig, hsh))
            # check signing and derivation
            prv = ROOT.derive([0, i])
            tweaked = prv.taproot_tweak(b"")
            self.assertEqual(pub.xonly(), tweaked.xonly())
            sig2 = tweaked.schnorr_sign(hsh)
            self.assertTrue(pub.schnorr_verify(sig2, hsh))
            self.assertEqual(sig, sig2)
            # sign with individual pks
            sigcount = unsigned.sign_with(prv.key, SIGHASH.ALL)
            self.assertEqual(sigcount, 1)
            self.assertEqual(
                unsigned.inputs[i].final_scriptwitness,
                signed.inputs[i].final_scriptwitness,
            )

        # TODO: Won't need to populate derivation when a psbt with Taproot fields is
        # used for this test.
        for i, inp in enumerate(unsigned.inputs):
            prv = ROOT.derive([0, i])
            # remove final scriptwitness to test signing with root
            inp.final_scriptwitness = None
            # populate derivation; Taproot signing expects X-only pubkeys
            inp.bip32_derivations[PublicKey.from_xonly(prv.key.xonly())] = (
                DerivationPath(ROOT.my_fingerprint, [0, i])
            )

        # test signing with root key
        counter = unsigned.sign_with(ROOT, SIGHASH.ALL)
        self.assertEqual(counter, 2)
        for inp1, inp2 in zip(unsigned.inputs, signed.inputs):
            self.assertEqual(inp1.final_scriptwitness, inp2.final_scriptwitness)

            # Reset input for final part of test
            inp1.final_scriptwitness = None

        # test signing with psbtview, unsigned already has derivations
        stream = BytesIO(unsigned.serialize())
        psbtv = PSBTView.view(stream, compress=False)
        sigs = BytesIO()
        sigcount = psbtv.sign_with(ROOT, sigs, SIGHASH.ALL)
        self.assertEqual(sigcount, len(unsigned.inputs))
        v = sigs.getvalue()
        # check sigs are in the stream
        for inp in signed.inputs:
            self.assertTrue(inp.final_scriptwitness.items[0] in v)

    def test_taproot_internal_keyspend(self):
        """Should parse Taproot `PSBT_IN_TAP_BIP32_DERIVATION` field and populate
        `taproot_bip32_derivations` in each input."""
        psbt_bytes = unhexlify(TAPROOT_01)
        psbt_act = PSBT.parse(psbt_bytes)
        inp = psbt_act.inputs[0]
        self.assertTrue(inp.is_taproot)

        # Should have extracted: X-only pubkey, ([leaf_hashes], DerivationPath)
        # from `PSBT_IN_TAP_BIP32_DERIVATION`
        self.assertTrue(len(inp.taproot_bip32_derivations) > 0)
        for pub in inp.taproot_bip32_derivations:
            leaf_hashes, der = inp.taproot_bip32_derivations[pub]
            self.assertTrue(der.fingerprint is not None)
            self.assertTrue(der.derivation is not None)

    def test_serialize_deserialize(self):
        """Tests that PSBT with taproot derivations serialized without losing any data"""
        for b64 in TAP_PSBTS:
            psbt = PSBT.from_string(b64)
            ser = psbt.to_string()
            self.assertEqual(len(ser), len(b64))
            psbt2 = PSBT.from_string(ser)
            assert psbt == psbt2

    def test_sign_internal(self):
        """Sign Taproot vectors with the internal key and match the expected sigs.

        The vectors carry only witness_utxo, yet every input is P2TR, so the
        default checks accept them without an opt-out.

        Breaking change: signing defaults to verify_utxos=True; Taproot-only PSBTs
        are the exception that still signs without non_witness_utxo.
        """
        for b64psbt, sigs in zip(TAP_PSBTS, TAP_SIGS):
            psbt = PSBT.from_string(b64psbt)
            # Witness-only Taproot vectors pass the default checks: every
            # signature commits to all input amounts.
            psbt.sign_with(KEY_A)
            self.assertEqual(psbt.inputs[0].final_scriptwitness.items[0], sigs[0])

    def test_sign_taptree(self):
        """Test we can sign with internal key"""
        psbt = PSBT.from_string(TAPTREE_PSBT)
        for key in TAPTREE_KEYS:
            psbt.sign_with(key)
        # check internal key signature
        self.assertEqual(psbt.inputs[0].final_scriptwitness.items[0], TAPTREE_SIGS[0])
        # check taptree signatures
        for sig in TAPTREE_SIGS[1:]:
            self.assertTrue(sig in psbt.inputs[0].taproot_sigs.values())

    def test_sign_taptree_with_explicit_sighash(self):
        """A sighash other than SIGHASH_DEFAULT is appended to every Taproot
        signature, key path and script path (BIP341), and each signature
        verifies against the sighash of its leaf."""
        psbt = PSBT.from_string(TAPTREE_PSBT)
        for key in TAPTREE_KEYS:
            psbt.sign_with(key, SIGHASH.ALL)
        inp = psbt.inputs[0]
        witness = inp.final_scriptwitness.items[0]
        self.assertEqual(len(witness), 65)
        self.assertEqual(witness[64], SIGHASH.ALL)
        self.assertEqual(inp.taproot_key_sig, witness)
        leaves = {}
        for sc in inp.taproot_scripts.values():
            script = Script(sc[:-1])
            leaf = tagged_hash("TapLeaf", bytes([sc[-1]]) + script.serialize())
            leaves[leaf] = (script, sc[-1])
        self.assertEqual(len(inp.taproot_sigs), len(TAPTREE_SIGS) - 1)
        for (pub, leaf), sig in inp.taproot_sigs.items():
            self.assertEqual(len(sig), 65)
            self.assertEqual(sig[64], SIGHASH.ALL)
            script, leaf_version = leaves[leaf]
            h = psbt.sighash(
                0,
                sighash=SIGHASH.ALL,
                ext_flag=1,
                script=script,
                leaf_version=leaf_version,
            )
            self.assertTrue(pub.schnorr_verify(SchnorrSig.parse(sig[:64]), h))

    def test_tapkey_skips_an_input_that_is_not_taproot(self):
        """sign_input_with_tapkey() adds nothing to a SegWit v0 input."""
        root, honest, _ = _fee_attack_fixture()
        inp = honest.inputs[0]
        self.assertFalse(inp.is_taproot)
        self.assertEqual(honest.sign_input_with_tapkey(root.derive([0]).key, 0), 0)
        self.assertIsNone(inp.final_scriptwitness)
        self.assertIsNone(inp.taproot_key_sig)
        self.assertFalse(inp.taproot_sigs)
        self.assertFalse(inp.partial_sigs)

    def test_owns(self):
        d = Descriptor.from_string("tr(%s/86h/1h/0h/{0,1}/*)" % KEY_A)
        psbt = PSBT.from_string(TAP_PSBTS[0])
        # in this PSBT whenever we have derivations it is owned by the descriptor
        for sc in psbt.inputs + psbt.outputs:
            self.assertEqual(d.owns(sc), bool(sc.taproot_bip32_derivations))

    def test_sign_psbtview(self):
        psbt = PSBT.from_string(TAP_PSBTS[0])
        b = BytesIO(psbt.serialize())
        psbtv = PSBTView.view(b)
        # sign into signature stream
        sigs_stream = BytesIO()
        psbt.sign_with(KEY_A)
        psbtv.sign_with(KEY_A, sigs_stream)
        sigs_stream.seek(0, 0)
        # serialize psbtview into bytestream and parse back into psbt - for convenient
        ser = BytesIO()
        psbtv.write_to(ser, extra_input_streams=[sigs_stream])
        ser.seek(0, 0)
        psbt2 = PSBT.read_from(ser)
        # check signatures in every input
        for inp1, inp2 in zip(psbt.inputs, psbt2.inputs):
            self.assertTrue(bool(inp1.final_scriptwitness))  # test not empty
            self.assertEqual(
                inp1.final_scriptwitness, inp2.final_scriptwitness
            )  # test psbt and psbtview give the same results

    def test_tapkey_requires_all_input_proofs(self):
        """A Taproot signature is safe without proofs only if every input is Taproot.

        Breaking change: sign_input_with_tapkey() defaults to verify_utxos=True and
        checks all inputs.
        """
        root, honest, _ = _fee_attack_fixture()
        key = root.derive([0]).key
        previous = honest.inputs[0].non_witness_utxo
        previous.vout[0].script_pubkey = p2tr(key.get_public_key())
        honest.inputs[0].txid = previous.txid()

        for missing in (False, True):
            request = PSBT.parse(honest.serialize())
            if missing:
                request.inputs[1].non_witness_utxo = None
            view = PSBTView.view(BytesIO(request.serialize()))
            scope = view.input(0)
            if missing:
                with self.assertRaises(PSBTError):
                    request.sign_input_with_tapkey(key, 0)
                with self.assertRaises(PSBTError):
                    view.sign_input_with_tapkey(key, 0, inp=scope)
                self.assertIsNone(request.inputs[0].final_scriptwitness)
                self.assertIsNone(scope.final_scriptwitness)
            else:
                self.assertEqual(request.sign_input_with_tapkey(key, 0), 1)
                self.assertEqual(view.sign_input_with_tapkey(key, 0, inp=scope), 1)
                pub = PublicKey.from_xonly(
                    request.inputs[0].utxo.script_pubkey.data[2:]
                )
                for inp in (request.inputs[0], scope):
                    sig = SchnorrSig.parse(inp.final_scriptwitness.items[0])
                    self.assertTrue(
                        pub.schnorr_verify(
                            sig, honest.sighash(0, sighash=SIGHASH.DEFAULT)
                        )
                    )

    def test_psbt_tapkey_missing_utxo_raises_psbt_error(self):
        """Callers catch PSBTError for malformed PSBTs.

        Breaking change: is_taproot raises PSBTError instead of AttributeError without a
        UTXO.
        """
        root, psbt, _ = _fee_attack_fixture()
        psbt.inputs[0].non_witness_utxo = None
        psbt.inputs[0].witness_utxo = None
        for verify_utxos in (True, False):
            with self.assertRaises(PSBTError):
                psbt.sign_input_with_tapkey(
                    root.derive([0]).key, 0, verify_utxos=verify_utxos
                )
        self.assertIsNone(psbt.inputs[0].final_scriptwitness)
        self.assertIsNone(psbt.inputs[0].taproot_key_sig)

    def test_psbtview_tapkey_missing_utxo_raises_psbt_error(self):
        """Callers catch PSBTError for malformed PSBTs.

        Breaking change: is_taproot raises PSBTError instead of AttributeError without a
        UTXO.
        """
        root, psbt, _ = _fee_attack_fixture()
        psbt.inputs[0].non_witness_utxo = None
        psbt.inputs[0].witness_utxo = None
        view = PSBTView.view(BytesIO(psbt.serialize()))
        scope = view.input(0)
        for verify_utxos in (True, False):
            with self.assertRaises(PSBTError):
                view.sign_input_with_tapkey(
                    root.derive([0]).key, 0, inp=scope, verify_utxos=verify_utxos
                )
        self.assertIsNone(scope.final_scriptwitness)
        self.assertFalse(scope.taproot_sigs)

    def test_merged_taproot_utxo_is_used_for_sighash(self):
        """The signature must commit to the UTXO that was checked.

        Breaking change: PSBTView Taproot sighash uses the merged scope's UTXO and no
        longer reuses cached amount hashes.
        """
        root, honest, _ = _fee_attack_fixture()
        key = root.derive([0]).key
        previous = honest.inputs[0].non_witness_utxo
        previous.vout[0].script_pubkey = p2tr(key.get_public_key())
        honest.inputs[0].txid = previous.txid()
        request = PSBT.parse(honest.serialize())
        request.inputs[0].witness_utxo.value = 20_000
        request.inputs[0].witness_utxo.script_pubkey = p2tr(
            root.derive([1]).get_public_key()
        )
        view = PSBTView.view(
            BytesIO(request.serialize()), compress=CompressMode.KEEP_ALL
        )
        view.sighash(0, sighash=SIGHASH.DEFAULT)
        extra = InputScope(vin=honest.inputs[0].vin)
        extra.witness_utxo = honest.inputs[0].witness_utxo
        sigs = BytesIO()
        self.assertEqual(view.sign_input(0, key, sigs, extra_scope_data=extra), 1)
        sigs.write(b"\x00")
        sigs.seek(0)
        signed = InputScope.read_from(sigs)
        sig = SchnorrSig.parse(signed.final_scriptwitness.items[0])
        pub = PublicKey.from_xonly(honest.inputs[0].utxo.script_pubkey.data[2:])
        self.assertTrue(
            pub.schnorr_verify(sig, honest.sighash(0, sighash=SIGHASH.DEFAULT))
        )

    def test_witness_only_taproot_is_accepted(self):
        """BIP341 signatures commit to every amount; a false one cannot change the fee.

        Breaking change: the only case where the new defaults accept inputs without
        non_witness_utxo.
        """
        keys, _, psbt = _witness_only_fixture()
        view = PSBTView.view(BytesIO(psbt.serialize()))
        # verify() stays a strict check that every previous transaction is present.
        for strict_verify in (psbt.verify, view.verify):
            with self.assertRaises(PSBTError):
                strict_verify()
        self.assertEqual(psbt.fee(), 99_990_000)
        self.assertEqual(view.fee(), 99_990_000)
        self.assertEqual(sum(psbt.sign_with(key) for key in keys), 2)
        for i, key in enumerate(keys):
            self.assertTrue(
                _keypath_sig_valid(psbt, i, psbt.inputs[i].final_scriptwitness)
            )
            sigs = BytesIO()
            self.assertEqual(view.sign_input(i, key, sigs), 1)
            sigs.write(b"\x00")
            sigs.seek(0)
            signed = InputScope.read_from(sigs)
            self.assertTrue(_keypath_sig_valid(psbt, i, signed.final_scriptwitness))
        self.assertEqual(view.sign_with(keys[0], BytesIO()), 1)

    def test_witness_only_needs_proofs_without_taproot_commitment(self):
        """Mixed inputs or ANYONECANPAY keep the strict previous-transaction rule.

        Breaking change: such transactions need non_witness_utxo for every input by
        default.
        """
        acp = SIGHASH.ALL | SIGHASH.ANYONECANPAY
        for case in ("mixed inputs", "input sighash", "requested sighash"):
            keys, _, psbt = _witness_only_fixture(
                ("p2tr", "p2wpkh") if case == "mixed inputs" else ("p2tr", "p2tr")
            )
            if case == "input sighash":
                psbt.inputs[1].sighash_type = acp
            sighash = acp if case == "requested sighash" else None
            view = PSBTView.view(BytesIO(psbt.serialize()))
            sigs = BytesIO()
            operations = [
                lambda: psbt.sign_with(keys[0], sighash=sighash),
                lambda: view.sign_with(keys[0], sigs, sighash=sighash),
                lambda: view.sign_input(0, keys[0], sigs, sighash=sighash),
            ]
            if sighash is None:
                operations += [psbt.fee, view.fee]
            else:
                operations += [
                    lambda: psbt.sign_input_with_tapkey(keys[0], 0, sighash=acp),
                    lambda: view.sign_input_with_tapkey(keys[0], 0, sighash=acp),
                ]
            for operation in operations:
                with self.assertRaises(PSBTError) as error:
                    operation()
                self.assertEqual(str(error.exception), "Missing non_witness_utxo")
            self.assertIsNone(psbt.inputs[0].final_scriptwitness)
            self.assertEqual(sigs.getvalue(), b"")
            if case == "input sighash":
                # Another input's ANYONECANPAY does not weaken this signature.
                self.assertEqual(psbt.sign_with(keys[0]), 1)

    def test_witness_only_taproot_still_checks_present_proofs(self):
        """An optional proof is still checked when present.

        Breaking change: a mismatched non_witness_utxo raises even for Taproot-only
        transactions.
        """
        for conflict in ("wrong transaction", "amount"):
            keys, previous, psbt = _witness_only_fixture()
            if conflict == "wrong transaction":
                psbt.inputs[1].non_witness_utxo = previous[0]
                expected = "Previous txid doesn't match non_witness_utxo txid"
            else:
                psbt.inputs[1].non_witness_utxo = previous[1]
                psbt.inputs[1].witness_utxo = TransactionOutput(
                    20_000, previous[1].vout[0].script_pubkey
                )
                expected = "Witness UTXO does not match previous transaction"
            view = PSBTView.view(BytesIO(psbt.serialize()))
            sigs = BytesIO()
            for operation in (
                psbt.fee,
                lambda: psbt.sign_with(keys[0]),
                view.fee,
                lambda: view.sign_with(keys[0], sigs),
            ):
                with self.assertRaises(PSBTError) as error:
                    operation()
                self.assertEqual(str(error.exception), expected)
            self.assertIsNone(psbt.inputs[0].final_scriptwitness)
            self.assertEqual(sigs.getvalue(), b"")

    def test_false_witness_only_data_invalidates_taproot_signatures(self):
        """Why the exception is safe: each signature commits to every input.

        Breaking change: this is why the new defaults accept witness-only Taproot
        inputs.
        """
        # An understated amount shows a small fee, but every signature fails.
        keys, _, honest = _witness_only_fixture()
        request = PSBT.parse(honest.serialize())
        request.inputs[1].witness_utxo.value = 20_000
        self.assertEqual(request.fee(), 10_000)
        self.assertEqual(sum(request.sign_with(key) for key in keys), 2)
        for i in range(2):
            witness = request.inputs[i].final_scriptwitness
            self.assertFalse(_keypath_sig_valid(honest, i, witness))

        # A SegWit v0 input relabelled as P2TR gets no ECDSA signature, and the
        # real Taproot input's signature fails.
        keys, _, honest = _witness_only_fixture(("p2tr", "p2wpkh"))
        request = PSBT.parse(honest.serialize())
        request.inputs[1].witness_utxo.script_pubkey = p2tr(keys[1].get_public_key())
        for key in keys:
            request.sign_with(key)
        self.assertFalse(request.inputs[1].partial_sigs)
        witness = request.inputs[0].final_scriptwitness
        self.assertFalse(_keypath_sig_valid(honest, 0, witness))

    def test_witness_only_reread_requests_cannot_combine(self):
        """Mutable storage must not revive the two-request fee attack.

        Each request understates a different input until fee() returns, so
        each shows a 10,000 sat fee. If signing trusts the honest amount it
        re-reads for the signed input, each request yields one signature valid
        for the honest transaction, and together they pay 99,990,000 sat.

        Breaking change: PSBTView signing raises if a witness-only input differs from
        the scan.
        """
        keys, _, honest = _witness_only_fixture()
        raw = honest.serialize()
        valid = []
        for target in range(2):
            view, fee = _shown_fee_then_honest(raw, target)
            self.assertEqual(fee, 10_000)
            sigs = BytesIO()
            try:
                view.sign_input(target, keys[target], sigs)
            except PSBTError:
                valid.append(False)  # refusing to sign is safe
                continue
            sigs.write(b"\x00")
            sigs.seek(0)
            witness = InputScope.read_from(sigs).final_scriptwitness
            valid.append(
                witness is not None and _keypath_sig_valid(honest, target, witness)
            )
        self.assertFalse(
            all(valid),
            "Two requests showing a 10,000 sat fee combine into a valid "
            "transaction paying %d sat" % honest.fee(),
        )

    def test_witness_only_signing_rejects_input_changed_after_fee(self):
        """A re-read witness-only input must match the amount fee() showed.

        test_psbtview applies the same rule to SegWit v0 inputs: data re-read
        for signing is checked, not trusted.

        Breaking change: PSBTView signing raises if a witness-only input differs from
        the scan.
        """
        keys, _, honest = _witness_only_fixture()
        raw = honest.serialize()
        for single_input in (True, False):
            for target in range(2):
                view, _ = _shown_fee_then_honest(raw, target)
                sigs = BytesIO()
                with self.assertRaises(
                    PSBTError,
                    msg="%s signed input %d after its amount changed"
                    % ("sign_input" if single_input else "sign_with", target),
                ):
                    if single_input:
                        view.sign_input(target, keys[target], sigs)
                    else:
                        view.sign_with(keys[target], sigs)
                self.assertEqual(_released_witnesses(sigs), [])

    def test_taproot_input_field_sizes(self):
        """BIP371 signatures are 64 or 65 bytes, and a leaf script is keyed by
        a BIP341 control block of 33 + 32m bytes (m <= 128) and ends with its
        leaf version. Any size used to be accepted."""
        xonly = unhexlify(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        )
        script_sig_key = b"\x14" + xonly + bytes(32)
        cases = []
        for size, valid in ((64, True), (65, True), (0, False), (63, False)):
            cases.append((b"\x13", bytes(size), valid))
            cases.append((script_sig_key, bytes(size), valid))
        cases.append((script_sig_key, bytes(66), False))
        for size, valid in (
            (33, True),
            (65, True),
            (33 + 32 * 128, True),
            (0, False),
            (32, False),
            (34, False),
            (96, False),
            (98, False),
            (33 + 32 * 129, False),
        ):
            cases.append((b"\x15" + bytes(size), b"\x51\xc0", valid))
        cases.append((b"\x15" + bytes(33), b"", False))
        for key, value, valid in cases:
            data = key_value(key, value) + b"\x00"
            if valid:
                InputScope.read_from(BytesIO(data))
            else:
                with self.assertRaises(PSBTError):
                    InputScope.read_from(BytesIO(data))

    def test_taproot_internal_key_and_merkle_root_fields(self):
        """BIP371's PSBT_IN_TAP_INTERNAL_KEY, PSBT_IN_TAP_MERKLE_ROOT and
        PSBT_OUT_TAP_INTERNAL_KEY keys have no key data, and the Merkle root
        is a 32-byte hash. Key data and roots of any size were accepted."""
        xonly = unhexlify(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        )
        for cls, key, value in (
            (InputScope, b"\x17", xonly),
            (InputScope, b"\x18", bytes(range(32))),
            (OutputScope, b"\x05", xonly),
        ):
            scope = cls.read_from(BytesIO(key_value(key, value) + b"\x00"))
            self.assertEqual(scope.serialize(), key_value(key, value) + b"\x00")
            for extra in (b"\x00", xonly):
                data = key_value(key + extra, value) + b"\x00"
                with self.assertRaises(PSBTError):
                    cls.read_from(BytesIO(data))
        for size in (0, 31, 33, 64):
            data = key_value(b"\x18", bytes(size)) + b"\x00"
            with self.assertRaises(PSBTError):
                InputScope.read_from(BytesIO(data))

    def test_single_sighash_needs_an_output(self):
        """BIP341 fails SIGHASH_SINGLE when no output has the input's index;
        Transaction.sighash_taproot() raised IndexError."""
        tx = Transaction(
            vin=[TransactionInput(bytes(32), 0), TransactionInput(bytes(32), 1)],
            vout=[TransactionOutput(1000, Script(b"\x51"))],
        )
        scripts = [Script(b"\x51\x20" + bytes(32))] * 2
        for sighash in (SIGHASH.SINGLE, SIGHASH.SINGLE | SIGHASH.ANYONECANPAY):
            tx.sighash_taproot(0, scripts, [1000, 1000], sighash=sighash)
            with self.assertRaises(TransactionError):
                tx.sighash_taproot(1, scripts, [1000, 1000], sighash=sighash)
