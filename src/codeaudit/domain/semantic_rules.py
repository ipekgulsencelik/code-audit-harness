"""Bounded Python evaluation-semantics review without target execution."""
import ast
from typing import Iterator

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_MUTABLE_EXPRESSIONS = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)


def mutable_default_violations(
    tree: ast.AST, path: str, is_test_file: bool,
) -> Iterator[tuple[str, int, int]]:
    """INT003: mutable literal or comprehension defaults evaluated once.

    Count direct mutable expressions only. Do not resolve calls, names,
    annotations, or mutable objects nested inside other expressions.
    Intentional shared defaults are possible; this is a review signal.
    """
    if is_test_file:
        return
    for function in ast.walk(tree):
        if not isinstance(function, _FUNCTIONS):
            continue
        defaults = (*function.args.defaults, *function.args.kw_defaults)
        count = sum(isinstance(default, _MUTABLE_EXPRESSIONS) for default in defaults)
        if count:
            yield "mutable_default", function.lineno, count
