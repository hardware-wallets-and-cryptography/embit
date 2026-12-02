"""S6: which annotations CPython 3.10/3.13/3.15 and MicroPython evaluate at runtime
(class-level, quoted, in methods, a local TYPE_CHECKING guard). Prints 'ok ...' everywhere.
Run it with each interpreter; no embit import."""


class A:
    X: int | None = None
    Y: "Undefined1[int]"
    Z: str

    def __init__(self):
        self.a: Undefined2[int] = 1
        b: Undefined3 = 2
        self.b = b


def f(x: "Undefined4") -> "Undefined5":
    return x


TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import BinaryIO

print("ok", A.X, A().a, A().b, f(3), hasattr(A, "Z"))
