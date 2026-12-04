""".venv/bin/python hardening-notes/tools/mypycount.py [PYTHON]: mypy's errors in
src, inside liquid/ and outside it, with pyproject.toml as it is and with its
embit.liquid override removed (a copy in a temporary directory, passed with
--config-file; mypy_path is relative to the working directory, so run it from the
repository root). PYTHON must be a Python 3.10, the only CPython allowed
("Interpreters" in hardening-notes/README.md); it defaults to the interpreter
running this script, and mypy's target is that interpreter's version.
"""

import os
import subprocess
import sys
import tempfile

python = sys.argv[1] if len(sys.argv) > 1 else sys.executable


def without_liquid_override(text):
    blocks, block = [], []
    for line in text.splitlines(keepends=True):
        if line.startswith("[") and block:
            blocks.append(block)
            block = []
        block.append(line)
    blocks.append(block)
    kept = [
        b
        for b in blocks
        if not (
            b[0].strip() == "[[tool.mypy.overrides]]" and "embit.liquid" in "".join(b)
        )
    ]
    if len(kept) != len(blocks) - 1:
        sys.exit("expected exactly one [[tool.mypy.overrides]] table for embit.liquid")
    return "".join("".join(b) for b in kept)


def count(args):
    out = subprocess.run(
        [python, "-m", "mypy"] + args + ["src"], capture_output=True, text=True
    ).stdout
    errors = [line for line in out.splitlines() if ": error:" in line]
    liquid = sum("/liquid/" in line.split(":", 1)[0] for line in errors)
    return liquid, len(errors) - liquid, out.strip().splitlines()[-1]


print("with the override:    liquid/ %d, outside %d (%s)" % count([]))
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "pyproject.toml")
    with open(path, "w") as f:
        f.write(without_liquid_override(open("pyproject.toml").read()))
    print(
        "without the override: liquid/ %d, outside %d (%s)"
        % count(["--config-file", path])
    )
