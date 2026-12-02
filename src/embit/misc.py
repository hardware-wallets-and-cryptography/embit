"""Misc utility functions used across embit"""

import sys

# mypy reads `if TYPE_CHECKING:` as true; CPython and MicroPython never do
TYPE_CHECKING = False

# implementation-specific functions and libraries (mypy checks the CPython ones):
if not TYPE_CHECKING and sys.implementation.name == "micropython":
    from micropython import const
    import secp256k1
else:
    # ec, bip32 and liquid.descriptor import the backend from here
    from .util import secp256k1 as secp256k1

    def const(x: int) -> int:
        return x


try:
    # if urandom is available from os module:
    from os import urandom as urandom
except ImportError:
    # otherwise - try reading from /dev/urandom
    def _urandom(n: int) -> bytes:
        with open("/dev/urandom", "rb") as f:
            return f.read(n)

    urandom = _urandom


def getrandbits(k: int) -> int:
    b = urandom(k // 8 + 1)
    modulus = 2**k  # type: int
    return int.from_bytes(b, "big") % modulus


def secure_randint(vmin: int, vmax: int) -> int:
    """
    Normal random.randint uses PRNG that is not suitable
    for cryptographic applications.
    This one uses os.urandom for randomness.
    """
    import math

    if vmax <= vmin:
        raise ValueError("vmax must be greater than vmin")
    delta = vmax - vmin
    nbits = math.ceil(math.log2(delta + 1))
    randn = getrandbits(nbits)
    while randn > delta:
        randn = getrandbits(nbits)
    return vmin + randn


def copy(a: bytes) -> bytes:
    """Ugly copy that works everywhere incl micropython"""
    if len(a) == 0:
        return b""
    return a[:1] + a[1:]


def read_until(s, chars=b",)(#"):
    """Read from stream until one of `char` characters.
    By default `chars=,)(#`.

    Return a tuple (result: bytes, char: bytes | None)
    where result is bytes read from the stream until char,
    char contains this character or None if the end of stream reached.
    """
    res = bytearray()
    while True:
        chunk = s.read(1)
        if len(chunk) == 0:
            return bytes(res), None
        if chunk in chars:
            return bytes(res), chunk
        # bytes += would copy the whole result for every character
        res += chunk
