"""python astsame.py REV FILE...: is each FILE's AST, docstrings removed, the
same at REV and in the working tree? Prints the files whose docstrings differ."""

import ast
import subprocess
import sys


def strip(tree):
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr):
            v = body[0].value
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                body[0] = ast.Pass()
    return ast.dump(tree)


def docs(tree):
    return [
        ast.get_docstring(n, clean=False)
        for n in ast.walk(tree)
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef))
    ]


rev = sys.argv[1]
for f in sys.argv[2:]:
    old = subprocess.run(
        ["git", "show", "%s:%s" % (rev, f)], capture_output=True, text=True, check=True
    ).stdout
    new = open(f).read()
    a, b = ast.parse(old), ast.parse(new)
    same_docs = docs(a) == docs(b)
    print(
        "%-32s code %s, docstrings %s"
        % (
            f,
            "same" if strip(a) == strip(b) else "DIFFERENT",
            "same" if same_docs else "changed",
        )
    )
