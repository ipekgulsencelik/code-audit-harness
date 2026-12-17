"""Bounded straight-line local assignment review; no target execution."""
import ast
from typing import Iterator

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _literal_assignment(statement: ast.stmt) -> str | None:
    """Only single-name assignments of literal constants, not expressions."""
    if (isinstance(statement, ast.Assign) and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
            and isinstance(statement.value, ast.Constant)):
        name = statement.targets[0].id
        if name != "_":
            return name
    return None


def _external_names(function: ast.AST) -> set[str]:
    # Deliberately conservative: declarations in nested scopes also exclude
    # that name from review in the enclosing function.
    return {name for node in ast.walk(function)
            if isinstance(node, (ast.Global, ast.Nonlocal)) for name in node.names}


def overwritten_assignment_violations(
    tree: ast.AST, path: str, is_test_file: bool,
) -> Iterator[tuple[str, int]]:
    """INT002: consecutive literal assignments to the same local name.

    Only direct function-body siblings are compared. Do not infer liveness
    across expressions, branches, handlers or calls. This is a review signal,
    not a proof that removing a store preserves every runtime observation.
    """
    if is_test_file:
        return
    for function in ast.walk(tree):
        if not isinstance(function, _FUNCTIONS):
            continue
        excluded = _external_names(function)
        for first, second in zip(function.body, function.body[1:]):
            name = _literal_assignment(first)
            if name is not None and name not in excluded and name == _literal_assignment(second):
                yield "overwritten_literal", first.lineno
