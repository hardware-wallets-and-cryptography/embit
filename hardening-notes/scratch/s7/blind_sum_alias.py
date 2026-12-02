from embit.util import ctypes_secp256k1 as s


def zeros():
    return b"\x00" * 32  # a code constant


last = zeros()
before = bytes(bytearray(last))
abfs = [bytes([1] * 32), bytes([2] * 32)]
res = s.pedersen_blind_generator_blind_sum([5, 5], abfs, [bytes([3] * 32), last], 1)
print("returned", res.hex()[:16], "| caller's last vbf changed:", last != before)
print("zeros() still zero:", zeros() == bytes(32))
