from . import secp256k1

try:
    from micropython import const
    const = lambda x: x
except ImportError:

    def const(x):
        return x
