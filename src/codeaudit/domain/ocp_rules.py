"""Syntactic review of explicit type-dispatch chains."""
import ast
from typing import Iterator


def _type_test(node: ast.expr) -> tuple[str, str] | None:
    if not isinstance(node, ast.Call) or node.keywords or len(node.args) != 2:
        return None
    if not isinstance(node.func, ast.Name) or node.func.id != "isinstance":
        return None
    subject, target = node.args
    if isinstance(subject, ast.Name) and isinstance(target, ast.Name):
        return subject.id, target.id
    return None


def _next_elif(node: ast.If) -> ast.If | None:
    if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
        child = node.orelse[0]
        if child.col_offset == node.col_offset:
            return child
    return None


def _dispatch_width(head: ast.If) -> int:
    """Count distinct simple types in a uniform chain, or zero if mixed."""
    initial = _type_test(head.test)
    if initial is None:
        return 0
    subject, target = initial
    targets = {target}
    current = _next_elif(head)
    while current is not None:
        test = _type_test(current.test)
        if test is None or test[0] != subject:
            return 0
        targets.add(test[1])
        current = _next_elif(current)
    return len(targets)


def type_dispatch_violations(
    tree: ast.AST, path: str, is_test_file: bool,
) -> Iterator[tuple[str, int, int]]:
    """SOL009: review explicit branching on at least three distinct types.

    A syntactic signal only: bare isinstance and type names are not resolved.
    Each if/elif chain is evaluated once; nested if statements are separate.
    """
    if is_test_file:
        return
    branches = [node for node in ast.walk(tree) if isinstance(node, ast.If)]
    continuations = {_next_elif(node) for node in branches}
    for head in branches:
        if head not in continuations:
            width = _dispatch_width(head)
            if width >= 3:
                yield "type_dispatch", head.lineno, width
