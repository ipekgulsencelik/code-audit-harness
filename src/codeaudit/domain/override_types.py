"""Small syntactic builtin-annotation compatibility model; never resolve types."""
import ast
from typing import Iterator

Method = ast.FunctionDef | ast.AsyncFunctionDef

# The numeric tower follows Python's conventional static typing promotion.
# Bare names are assumed to denote builtins, not resolved runtime bindings.
_SUPERTYPES = {
    "object": frozenset({"object"}),
    "str": frozenset({"str", "object"}),
    "bytes": frozenset({"bytes", "object"}),
    "bool": frozenset({"bool", "int", "float", "complex", "object"}),
    "int": frozenset({"int", "float", "complex", "object"}),
    "float": frozenset({"float", "complex", "object"}),
    "complex": frozenset({"complex", "object"}),
    "None": frozenset({"None", "object"}),
}


def _annotation(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Name) and node.id in _SUPERTYPES:
        return node.id
    if isinstance(node, ast.Constant) and node.value is None:
        return "None"
    return None


def accepts_type(original: ast.expr | None, proposed: ast.expr | None) -> bool | None:
    """Whether one recognized annotation accepts another; unknown is None."""
    old, new = _annotation(original), _annotation(proposed)
    if old is None or new is None:
        return None
    return new in _SUPERTYPES[old]


def _positional_layout(method: Method) -> tuple[tuple[str, ...], tuple[str, ...]]:
    args = method.args
    # The conventional receiver is known to be the first positional argument.
    if args.posonlyargs:
        return tuple(a.arg for a in args.posonlyargs[1:]), tuple(a.arg for a in args.args)
    return (), tuple(a.arg for a in args.args[1:])


def _matched_parameters(original: Method, proposed: Method) -> Iterator[tuple[ast.arg, ast.arg]]:
    """Compare only unchanged positional layouts and same-name keyword-only args."""
    if _positional_layout(original) == _positional_layout(proposed):
        old = (original.args.posonlyargs + original.args.args)[1:]
        new = (proposed.args.posonlyargs + proposed.args.args)[1:]
        yield from zip(old, new)
    old_keywords = {arg.arg: arg for arg in original.args.kwonlyargs}
    for arg in proposed.args.kwonlyargs:
        previous = old_keywords.get(arg.arg)
        if previous is not None:
            yield previous, arg


def narrowed_parameter_types(original: Method, proposed: Method) -> int:
    """Count explicitly incompatible recognized input annotations."""
    return sum(accepts_type(old.annotation, new.annotation) is False
               for old, new in _matched_parameters(original, proposed))


def incompatible_return_type(original: Method, proposed: Method) -> bool:
    """Covariance: the base return contract must accept the subtype's output."""
    return accepts_type(proposed.returns, original.returns) is False
