from . import secp256k1 as secp256k1

try:
    from micropython import const
except ImportError:

    def const(x):
        return x
