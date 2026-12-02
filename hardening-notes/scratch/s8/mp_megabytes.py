"""S8: time each long-string case of test_parsing's
test_megabyte_strings_are_bounded at the given lengths (the test uses 50,000
characters on MicroPython). Shows that 50 KB still catches the quadratic
parsers: at e46d69e^ base58 takes about 6.5 s, at 2279338^ the descriptor
cases 1.8 to 2.4 s, and since 2279338 every case at most 0.1 s.

cd /tmp && MICROPYPATH=<tree>/src \\
    <repo>/hardening-notes/embit-hardening/mp112/bin/micropython mp_megabytes.py 50000
"""

import gc
import sys
from time import ticks_diff, ticks_ms

from embit import base58, bech32, bip39
from embit.base import EmbitError
from embit.descriptor import Descriptor
from embit.script import address_to_scriptpubkey

for n in [int(a) for a in sys.argv[1:]]:
    for name, parse, prefix, filler, suffix in (
        ("base58", base58.decode, "", "z", ""),
        ("base58check", base58.decode_check, "", "2", ""),
        ("address bc1q", address_to_scriptpubkey, "bc1", "q", ""),
        ("address 1zz", address_to_scriptpubkey, "1", "z", ""),
        ("bech32", lambda s: bech32.decode("bc", s), "bc1", "q", ""),
        ("bip39", bip39.mnemonic_to_bytes, "", "abandon ", ""),
        ("wsh(aaa", Descriptor.from_string, "wsh(", "a", ""),
        ("wpkh(zzz)", Descriptor.from_string, "wpkh(", "z", ")"),
        ("older(999)", Descriptor.from_string, "wsh(older(", "9", "))"),
        ("older(0001)", Descriptor.from_string, "wsh(older(", "0", "1))"),
        ("vvv:older", Descriptor.from_string, "wsh(", "v", ":older(1))"),
    ):
        gc.collect()
        try:
            s = prefix + filler * (n // len(filler)) + suffix
            t = ticks_ms()
            try:
                parse(s)
                r = "parsed"
            except (EmbitError, ValueError) as e:
                r = type(e).__name__
            print(n, name, ticks_diff(ticks_ms(), t), "ms", r)
        except Exception as e:
            print(n, name, "EXCEPTION", type(e).__name__, e)
        s = None
