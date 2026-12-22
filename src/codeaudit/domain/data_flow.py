"""Bounded straight-line local assignment review; no target execution."""
import ast
from itertools import pairwise
from typing import Iterator

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_LOOPS = (ast.For, ast.AsyncFor, ast.While)
# Only these nodes can enclose another statement in the same local scope.
_CONTAINERS = (*_LOOPS, ast.If, ast.With, ast.AsyncWith, ast.Try, ast.TryStar,
               ast.ExceptHandler, ast.Match, ast.match_case)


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


def _local_bodies(function: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[list[ast.stmt]]:
    """Yield direct function and loop bodies without crossing a scope boundary."""
    yield function.body
    pending: list[ast.AST] = list(function.body)
    while pending:
        node = pending.pop()
        if not isinstance(node, _CONTAINERS):
            continue
        if isinstance(node, _LOOPS):
            yield node.body
        pending.extend(ast.iter_child_nodes(node))


def overwritten_assignment_violations(
    tree: ast.AST, path: str, is_test_file: bool,
) -> Iterator[tuple[str, int]]:
    """INT002: consecutive literal assignments to the same local name.

    Only siblings in one function or loop body are compared. Do not infer liveness
    across expressions, branches, handlers or calls. This is a review signal,
    not a proof that removing a store preserves every runtime observation.
    """
    if is_test_file:
        return
    for function in ast.walk(tree):
        if not isinstance(function, _FUNCTIONS):
            continue
        excluded = _external_names(function)
        for body in _local_bodies(function):
            for first, second in pairwise(body):
                name = _literal_assignment(first)
                if name is not None and name not in excluded and name == _literal_assignment(second):
                    yield "overwritten_literal", first.lineno
