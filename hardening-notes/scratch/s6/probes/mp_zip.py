"""S6: MicroPython's zip() takes no keyword arguments (why ruff's B905 is ignored).
No embit import."""

try:
    print(list(zip([1], [2], strict=True)))
except Exception as e:
    print(type(e).__name__, e)
