"""S6: `raise X from e` on MicroPython prints "Warning: exception chaining not supported"
where MICROPY_WARNINGS is on (unix port, esp32). No embit import."""

try:
    try:
        raise ValueError("inner")
    except Exception as e:
        raise KeyError("outer") from e
except KeyError as k:
    print("raised", type(k).__name__, k)
