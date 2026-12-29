"""Bounded statement-suite reachability; no target execution or inference."""
import ast
from typing import Iterator

_TERMINATORS = (ast.Return, ast.Raise, ast.Break, ast.Continue)


def _unreachable_start(suite: list[ast.stmt]) -> ast.stmt | None:
    """First sibling after a direct unconditional terminator."""
    for previous, current in zip(suite, suite[1:]):
        if isinstance(previous, _TERMINATORS):
            return current
    return None


def reachability_violations(
    tree: ast.AST, path: str, is_test_file: bool,
) -> Iterator[tuple[str, int]]:
    """INT001: one unreachable suffix per syntactic statement suite.

    Branch, handler, loop and finally suites are independent. We deliberately
    do not propagate termination across compound statements or infer values.
    """
    if is_test_file:
        return
    for node in ast.walk(tree):
        for field, value in ast.iter_fields(node):
            if field not in {"body", "orelse", "finalbody"}:
                continue
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                unreachable = _unreachable_start(value)
                if unreachable is not None:
                    yield "unreachable_suffix", unreachable.lineno
