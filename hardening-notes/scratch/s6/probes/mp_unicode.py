"""S6: the composed and decomposed passphrase strings of the BIP39 NFKD pin test, and the
missing unicodedata, on MicroPython. No embit import."""

composed = "ni\u00f1o caf\u00e9"
decomposed = "nin\u0303o cafe\u0301"
print(len(composed), len(decomposed), composed == decomposed)
print(composed.encode("utf-8"), decomposed.encode("utf-8"))
try:
    from unicodedata import normalize
except ImportError:
    print("no unicodedata: ImportError caught")
