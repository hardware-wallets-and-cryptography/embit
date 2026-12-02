"""S6: MicroPython ignores function annotations such as list[int] (CPython 3.10 evaluates
them). Run it with each interpreter; no embit import."""


def g(x: list[int], y: "int | None" = None) -> list[int]:
    return x


print(g([1, 2]))
