"""Conservative, same-module override signature review signals."""
import ast
from typing import Iterable, Iterator

from .override_types import incompatible_return_type, narrowed_parameter_types

Method = ast.FunctionDef | ast.AsyncFunctionDef


def _counts(names: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for name in names:
        counts[name] = counts.get(name, 0) + 1
    return counts


def _methods(cls: ast.ClassDef) -> dict[str, Method]:
    """Unique direct public instance methods with conventional receivers."""
    declared = [item for item in cls.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))]
    counts = _counts(item.name for item in declared)
    result: dict[str, Method] = {}
    for method in declared:
        positional = method.args.posonlyargs + method.args.args
        if (counts[method.name] == 1 and not method.name.startswith("_")
                and not method.decorator_list and positional
                and positional[0].arg == "self"):
            result[method.name] = method
    return result


def _required_keywords(method: Method) -> set[str]:
    return {arg.arg for arg, default in zip(method.args.kwonlyargs, method.args.kw_defaults)
            if default is None}


def _narrows_positional_capacity(original: Method, method: Method) -> bool:
    if method.args.vararg is not None:
        return False
    if original.args.vararg is not None:
        return True
    return (len(method.args.posonlyargs) + len(method.args.args)
            < len(original.args.posonlyargs) + len(original.args.args))


def _keyword_names(method: Method) -> set[str]:
    """Explicit keyword-capable names, excluding the bound receiver."""
    positional = method.args.args if method.args.posonlyargs else method.args.args[1:]
    return {arg.arg for arg in positional + method.args.kwonlyargs}


def _narrows_keyword_capacity(original: Method, method: Method) -> bool:
    if method.args.kwarg is not None:
        return False
    return original.args.kwarg is not None or bool(
        _keyword_names(original) - _keyword_names(method)
    )


def _required_counts(method: Method) -> tuple[int, int, int]:
    """Required positional-only, positional and total arguments, excluding self."""
    args = method.args
    positional = max(0, len(args.posonlyargs) + len(args.args) - len(args.defaults) - 1)
    positional_only = min(positional, max(0, len(args.posonlyargs) - 1))
    return positional_only, positional, positional + len(_required_keywords(method))


def _raises_required_arity(original: Method, method: Method) -> bool:
    old_only, old_positional, old_total = _required_counts(original)
    new_only, new_positional, new_total = _required_counts(method)
    return (new_only > old_only
            or (new_positional > old_positional and new_total > old_total))


def _method_violations(
    original: Method, method: Method,
) -> Iterator[tuple[str, int] | tuple[str, int, int]]:
    """Emit independent call-shape and annotation signals in rule order."""
    extra = _required_keywords(method) - _required_keywords(original)
    if extra:
        yield "override_required_keywords", method.lineno, len(extra)
    if _narrows_positional_capacity(original, method):
        yield "override_positional_capacity", method.lineno
    if _narrows_keyword_capacity(original, method):
        yield "override_keyword_capacity", method.lineno
    if _raises_required_arity(original, method):
        yield "override_required_arity", method.lineno
    narrowed = narrowed_parameter_types(original, method)
    if narrowed:
        yield "override_parameter_types", method.lineno, narrowed
    if incompatible_return_type(original, method):
        yield "override_return_type", method.lineno


def _local_override_violations(
    cls: ast.ClassDef, methods: dict[str, Method], seen: dict[str, dict[str, Method]],
) -> Iterator[tuple[str, int] | tuple[str, int, int]]:
    """Check only direct local overrides of the same sync/async kind."""
    if len(cls.bases) != 1 or not isinstance(cls.bases[0], ast.Name):
        return
    base = seen.get(cls.bases[0].id, {})
    for name, method in methods.items():
        original = base.get(name)
        if original is None or type(original) is not type(method):
            continue
        yield from _method_violations(original, method)


def override_violations(
    tree: ast.AST, path: str, is_test_file: bool,
) -> Iterator[tuple[str, int] | tuple[str, int, int]]:
    """SOL003–SOL008: narrowed call shapes and annotation compatibility on a direct local override.

    Only unique, undecorated top-level class definitions, one plain local base
    and unique direct undecorated instance methods are considered. No import,
    inheritance-chain, rebinding or runtime signature resolution is attempted.
    This is a review signal, not a behavioral substitutability proof.
    """
    if is_test_file or not isinstance(tree, ast.Module):
        return
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
    counts = _counts(node.name for node in classes)
    seen: dict[str, dict[str, Method]] = {}
    for cls in classes:
        if counts[cls.name] != 1 or cls.decorator_list or cls.keywords:
            continue
        methods = _methods(cls)
        yield from _local_override_violations(cls, methods, seen)
        seen[cls.name] = methods
