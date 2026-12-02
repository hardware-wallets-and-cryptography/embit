"""S6: `raise X from None` raises silently on MicroPython (compare mp_raise_from.py).
No embit import."""

try:
    try:
        raise ValueError("inner")
    except Exception as e:
        raise KeyError("outer") from None
except KeyError as k:
    print("raised", type(k).__name__, k)
