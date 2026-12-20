"""Threads share one secp256k1 context.

The ctypes backend serializes calls with a lock (`@locked`) because libsecp256k1
contexts are not safe for concurrent use. These tests run the same Bitcoin-only
workload sequentially and then from many threads at once, through the public
API only, and require identical results.

They run on any backend. Failures inside a thread are collected and re-raised
here: an exception in a thread would otherwise not fail the test.
"""

import threading
from hashlib import sha256
from unittest import TestCase, skipUnless

from embit.bip32 import HDKey
from embit.ec import PrivateKey, PublicKey, SchnorrSig, Signature
from embit.util import secp256k1

try:
    from embit.util import ctypes_secp256k1
except Exception:  # no ctypes, or no libsecp256k1 to load: pure-Python backend
    ctypes_secp256k1 = None

THREADS = 8
ROUNDS = 3
# a deadlock must fail the test, not hang the run
JOIN_TIMEOUT = 120


def _workload(n):
    """Derive, sign, verify and tweak with inputs that depend on n only.

    Everything it uses is deterministic (RFC6979 ECDSA, BIP340 with zero aux
    data), so any thread must get the same bytes as a sequential run.
    """
    seed = sha256(b"embit threading seed %d" % n).digest()
    root = HDKey.from_seed(seed)
    child = root.derive([n, 2**31 + n, 7])
    msg = sha256(b"embit threading message %d" % n).digest()

    pub = child.key.get_public_key()
    sig = child.key.sign(msg)
    assert pub.verify(sig, msg)
    assert PublicKey.parse(pub.sec()).sec() == pub.sec()
    assert Signature.parse(sig.serialize()).serialize() == sig.serialize()

    schnorr = child.key.schnorr_sign(msg)
    assert pub.schnorr_verify(schnorr, msg)
    assert SchnorrSig.parse(schnorr.serialize()).serialize() == schnorr.serialize()

    tweaked = child.key.taproot_tweak(b"")
    out = [
        child.to_base58(),
        child.to_public().to_base58(),
        sig.serialize(),
        schnorr.serialize(),
        tweaked.sec(),
    ]
    if hasattr(secp256k1, "ecdh"):
        other = root.derive([n + 1]).key
        out.append(child.key.ecdh(other.get_public_key()))
    return out


class ThreadingTest(TestCase):
    def run_threads(self, target, count=THREADS):
        """Start `count` threads of target(index) together; return their results.

        Fails on an exception in a thread or on a thread that does not finish.
        """
        results = [None] * count
        errors = []
        barrier = threading.Barrier(count)

        def run(index):
            try:
                barrier.wait(JOIN_TIMEOUT)
                results[index] = target(index)
            except BaseException as e:  # noqa: B036
                errors.append((index, repr(e)))

        threads = [
            threading.Thread(target=run, args=(i,), daemon=True) for i in range(count)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(JOIN_TIMEOUT)
        self.assertEqual([t.name for t in threads if t.is_alive()], [], "deadlock")
        self.assertEqual(errors, [])
        return results

    def test_same_work_in_every_thread(self):
        """Threads that all do the same work get the sequential result."""
        expected = [_workload(n) for n in range(ROUNDS)]
        results = self.run_threads(
            lambda _: [_workload(n) for n in range(ROUNDS)],
        )
        for result in results:
            self.assertEqual(result, expected)

    def test_different_work_in_every_thread(self):
        """Each thread works on its own keys, in a different order."""
        expected = {n: _workload(n) for n in range(THREADS)}

        def work(index):
            order = list(range(THREADS))
            order = order[index:] + order[:index]
            return {n: _workload(n) for n in order}

        for result in self.run_threads(work):
            self.assertEqual(result, expected)

    def test_shared_key_objects(self):
        """One key, public key and signature are used by all threads at once."""
        key = PrivateKey(sha256(b"embit shared key").digest())
        pub = key.get_public_key()
        msg = sha256(b"embit shared message").digest()
        sig = key.sign(msg)
        schnorr = key.schnorr_sign(msg)

        def work(_):
            for _ in range(ROUNDS * 3):
                assert pub.verify(sig, msg)
                assert pub.schnorr_verify(schnorr, msg)
                assert key.sign(msg).serialize() == sig.serialize()
                assert key.schnorr_sign(msg).serialize() == schnorr.serialize()
                assert key.get_public_key().sec() == pub.sec()
            return True

        self.assertEqual(self.run_threads(work), [True] * THREADS)

    def test_a_failure_in_one_thread_does_not_block_the_others(self):
        """A wrong input raises in its own thread; the lock is released."""
        good = sha256(b"embit failing thread").digest()

        def work(index):
            if index % 2:
                try:
                    secp256k1.ec_pubkey_parse(b"\x05" * 33)
                except Exception:  # noqa: S110
                    return "failed"
                raise AssertionError("an invalid public key was parsed")
            return PrivateKey(good).get_public_key().sec()

        results = self.run_threads(work)
        sec = PrivateKey(good).get_public_key().sec()
        expected = [sec if i % 2 == 0 else "failed" for i in range(THREADS)]
        self.assertEqual(results, expected)

    @skipUnless(
        ctypes_secp256k1 is not None,
        "libsecp256k1 ctypes backend unavailable; pure-Python fallback in use",
    )
    def test_ctypes_calls_wait_for_the_lock(self):
        """With the backend lock held elsewhere, a call blocks until it is free.

        The workload tests above can't tell a missing lock from a working one:
        libsecp256k1 happens to tolerate concurrent calls on a shared context.
        """
        done = threading.Event()

        def call():
            ctypes_secp256k1.ec_pubkey_create(bytes(31) + b"\x01")
            done.set()

        thread = threading.Thread(target=call, daemon=True)
        with ctypes_secp256k1._lock:
            thread.start()
            self.assertFalse(done.wait(0.5), "call ran without the lock")
        self.assertTrue(done.wait(JOIN_TIMEOUT), "call did not resume")
        thread.join(JOIN_TIMEOUT)
