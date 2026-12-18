# BIP32 Test vectors:
# https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#Test_Vectors

from binascii import unhexlify
from embit.bip32 import HARDENED_INDEX, HDKey, HDError, detect_version
from embit.ec import ECError, PublicKey
from embit.networks import NETWORKS
from unittest import TestCase

HARD = lambda x: x + 0x80000000

SEEDS = [
    "000102030405060708090a0b0c0d0e0f",
    "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
    "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
]

DERIVE_VECTORS = [
    # Vector 1: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-1
    (  # Chain m
        SEEDS[0],
        [],
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
    ),
    (  # Chain m/0H
        SEEDS[0],
        [HARD(0)],
        "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
    ),
    (  # Chain m/0H/1
        SEEDS[0],
        [HARD(0), 1],
        "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
    ),
    (  # Chain m/0H/1/2H
        SEEDS[0],
        [HARD(0), 1, HARD(2)],
        "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
        "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
    ),
    (  # Chain m/0H/1/2H/2
        SEEDS[0],
        [HARD(0), 1, HARD(2), 2],
        "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
        "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
    ),
    (  # Chain m/0H/1/2H/2/1000000000
        SEEDS[0],
        [HARD(0), 1, HARD(2), 2, 1000000000],
        "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
        "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
    ),
    # Vector 2: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-2
    (  # Chain m
        SEEDS[1],
        [],
        "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
        "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
    ),
    (  # Chain m/0
        SEEDS[1],
        [0],
        "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
        "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
    ),
    (  # Chain m/0/2147483647H
        SEEDS[1],
        [0, HARD(2147483647)],
        "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
        "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
    ),
    (  # Chain m/0/2147483647H/1
        SEEDS[1],
        [0, HARD(2147483647), 1],
        "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
        "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
    ),
    (  # Chain m/0/2147483647H/1/2147483646H
        SEEDS[1],
        [0, HARD(2147483647), 1, HARD(2147483646)],
        "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
    ),
    (  # Chain m/0/2147483647H/1/2147483646H/2
        SEEDS[1],
        [0, HARD(2147483647), 1, HARD(2147483646), 2],
        "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
        "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
    ),
    # Vector 3: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-3
    (  # Chain m
        SEEDS[2],
        [],
        "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
        "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
    ),
    (  # Chain m/0H
        SEEDS[2],
        [HARD(0)],
        "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
        "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
    ),
    # Vector 4: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-4
    (  # Chain m
        SEEDS[3],
        [],
        "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
        "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa",
    ),
    (  # Chain m/0H
        SEEDS[3],
        [HARD(0)],
        "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
        "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m",
    ),
    (  # Chain m/0H/1H
        SEEDS[3],
        [HARD(0), HARD(1)],
        "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
        "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt",
    ),
]

FROM_BASE58_ERROR_VECTORS = (
    # Vector 5: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-5
    (  # Invalid (pubkey version / prvkey mismatch)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
        HDError,
    ),
    (  # Invalid (prvkey version / pubkey mismatch)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
        HDError,
    ),
    (  # Invalid (invalid pubkey prefix 04)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
        ECError,
    ),
    (  # Invalid (invalid prvkey prefix 04)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
        ECError,
    ),
    (  # Invalid (invalid pubkey prefix 01)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
        ECError,
    ),
    (  # Invalid (invalid prvkey prefix 01)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
        ECError,
    ),
    (  # Invalid (zero depth with non-zero parent fingerprint)
        "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
        HDError,
    ),
    (  # Invalid (zero depth with non-zero parent fingerprint)
        "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
        HDError,
    ),
    (  # Invalid (zero depth with non-zero index)
        "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
        HDError,
    ),
    (  # Invalid (zero depth with non-zero index)
        "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
        HDError,
    ),
    (  # Invalid (unknown extended key version)
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
        HDError,
    ),
    (  # Invalid (unknown extended key version)
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
        HDError,
    ),
    (  # Invalid (private key 0 not in 1..n-1)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
        ECError,
    ),
    (  # Invalid (private key n not in 1..n-1)
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
        ECError,
    ),
    (  # Invalid (invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007)
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
        ECError,
    ),
    (  # Invalid (invalid checksum)
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
        ValueError,
    ),
)


class Bip32Test(TestCase):
    def test_bip32_derive(self):
        for seed, path, exp_xprv, exp_xpub in DERIVE_VECTORS:
            root_xprv = HDKey.from_seed(unhexlify(seed))
            act_xprv = root_xprv.derive(path)
            act_xpub = act_xprv.to_public()
            self.assertTrue(root_xprv.is_private)
            self.assertTrue(act_xprv.is_private)
            self.assertEqual(act_xprv.to_base58(), exp_xprv)
            self.assertEqual(act_xpub.to_base58(), exp_xpub)
            self.assertEqual(
                act_xpub.derive([10, 20]), act_xprv.derive([10, 20]).to_public()
            )

    def test_from_base58_errors(self):
        for inv_xkey, exp_err in FROM_BASE58_ERROR_VECTORS:
            with self.assertRaises(exp_err):
                HDKey.from_base58(inv_xkey)

    def test_identity(self):
        xkeys = [
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
        ]
        for data in xkeys:
            xkey_bytes = (HDKey.from_base58(data)).serialize()
            self.assertEqual((HDKey.parse(xkey_bytes)).to_base58(), data)

    def test_public_key_rules(self):
        """An HD public key is compressed, has no secret, can't sign and
        can't derive hardened children (BIP32: CKDpub fails for them)."""
        root = HDKey.from_seed(bytes(64))
        xpub = root.to_public()
        # without a version a public key gets the main network's xpub
        built = HDKey(xpub.key, xpub.chain_code)
        self.assertEqual(built.to_base58(), xpub.to_base58())
        self.assertTrue(built.get_public_key() is xpub.key)
        with self.assertRaises(HDError):
            HDKey(PublicKey.parse(xpub.key.sec(compressed=False)), xpub.chain_code)
        with self.assertRaises(HDError):
            xpub.secret
        with self.assertRaises(HDError):
            xpub.to_public()
        with self.assertRaises(HDError):
            xpub.sign(bytes(32))
        with self.assertRaises(HDError):
            xpub.schnorr_sign(bytes(32))
        for index in (0, HARDENED_INDEX):
            with self.assertRaises(HDError):
                xpub.child(index, hardened=True)
        with self.assertRaises(HDError):
            xpub.child(HARDENED_INDEX)

    def test_hardened_flag(self):
        """child(i, hardened=True) is child(i + 2^31) for i below 2^31."""
        root = HDKey.from_seed(bytes(64))
        for index in (0, 1, HARDENED_INDEX - 1):
            hardened = root.child(index, hardened=True)
            self.assertEqual(hardened, root.child(index + HARDENED_INDEX))
            self.assertEqual(hardened.child_number, index + HARDENED_INDEX)
        self.assertEqual(
            root.child(HARDENED_INDEX, hardened=True), root.child(HARDENED_INDEX)
        )

    def test_sign_and_verify(self):
        """The private key signs; both it and its public key verify."""
        xprv = HDKey.from_seed(bytes(64)).derive("m/84h/0h/0h/0/0")
        xpub = xprv.to_public()
        msg = bytes(range(32))
        other = bytes(range(1, 33))
        sig = xprv.sign(msg)
        ssig = xprv.schnorr_sign(msg)
        for key in (xprv, xpub):
            self.assertTrue(key.verify(sig, msg))
            self.assertFalse(key.verify(sig, other))
            self.assertTrue(key.schnorr_verify(ssig, msg))
            self.assertFalse(key.schnorr_verify(ssig, other))

    def test_explicit_versions(self):
        """to_base58() and to_public() take a version; to_public() needs one
        when the private version is no network's."""
        root = HDKey.from_seed(bytes(64))
        tprv = NETWORKS["test"]["xprv"]
        self.assertEqual(root.to_base58(version=tprv)[:4], "tprv")
        self.assertEqual(root.serialize(version=tprv)[:4], tprv)
        self.assertEqual(
            root.to_public(version=NETWORKS["test"]["xpub"]).to_base58()[:4], "tpub"
        )
        # a version next to xprv's still reads "xprv" but is no network's
        version = bytearray(NETWORKS["main"]["xprv"])
        version[3] += 1
        odd = HDKey(root.key, root.chain_code, version=bytes(version))
        self.assertEqual(odd.to_base58()[:4], "xprv")
        with self.assertRaises(HDError):
            odd.to_public()
        self.assertEqual(
            odd.to_public(version=NETWORKS["main"]["xpub"]), root.to_public()
        )

    def test_detect_version(self):
        """detect_version() picks SLIP-132's version for BIP84, BIP49 and
        BIP48 paths, and the test network for coin type 1."""
        root = HDKey.from_seed(bytes(64))
        xpub = root.to_public()
        for path, prefix in (
            ("m/84h/0h/0h", "z"),
            ("m/84h/1h/0h", "v"),
            ("m/49h/0h/0h", "y"),
            ("m/49h/1h/0h", "u"),
            ("m/48h/0h/0h/2h", "Z"),
            ("m/48h/0h/0h/1h", "Y"),
            ("m/48h/1h/0h/2h", "V"),
            ("m/48h/1h/0h/1h", "U"),
            ("m/48h/0h", "x"),  # too short for a BIP48 script type
            ("m/48h/0h/0h/3h", "x"),
            ("m/44h/0h/0h", "x"),
            ("m/44h/1h/0h", "t"),
        ):
            self.assertEqual(
                root.to_base58(version=detect_version(path))[:4], prefix + "prv"
            )
            self.assertEqual(
                xpub.to_base58(version=detect_version(path, default="xpub"))[:4],
                prefix + "pub",
            )
        # an explicit network wins over the coin type
        version = detect_version("m/84h/1h/0h", network=NETWORKS["main"])
        self.assertEqual(root.to_base58(version=version)[:4], "zprv")
