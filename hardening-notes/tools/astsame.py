""".venv/bin/python hardening-notes/tools/astsame.py [--annotations] REV FILE...:
is each FILE's AST, docstrings removed, the same at REV and in the working tree?
Prints the files whose docstrings differ. With --annotations, annotations are
removed too: argument and return annotations, `x: T = v` read as `x = v`, and a
bare `x: T` as pass.
"""

import ast
import subprocess
import sys


class NoAnnotations(ast.NodeTransformer):
    def visit_arg(self, node):
        node.annotation = None
        return node

    def visit_FunctionDef(self, node):
        node.returns = None
        self.generic_visit(node)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_AnnAssign(self, node):
        if node.value is None:
            return ast.Pass()
        return ast.Assign(targets=[node.target], value=node.value)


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


args = sys.argv[1:]
annotations = args[:1] == ["--annotations"]
if annotations:
    args = args[1:]
rev = args[0]
for f in args[1:]:
    old = subprocess.run(
        ["git", "show", "%s:%s" % (rev, f)], capture_output=True, text=True, check=True
    ).stdout
    new = open(f).read()
    a, b = ast.parse(old), ast.parse(new)
    same_docs = docs(a) == docs(b)
    if annotations:
        a, b = NoAnnotations().visit(a), NoAnnotations().visit(b)
    print(
        "%-32s code %s, docstrings %s"
        % (
            f,
            "same" if strip(a) == strip(b) else "DIFFERENT",
            "same" if same_docs else "changed",
        )
    )
