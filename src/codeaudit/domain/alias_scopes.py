"""Lexical import aliases for AST rules, without executing target code.

This is a flow-insensitive approximation, not Python's runtime name resolver.
Explicit imports in a scope take precedence over other bindings there.
"""
import ast
from typing import Mapping, Iterator


FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class AliasScope(Mapping[str, str]):
    """Read-only mapping interface with shared parent scopes."""

    def __init__(self, parent: "AliasScope | None" = None, *, class_scope: bool = False):
        self.parent = parent
        self.class_scope = class_scope
        self.explicit: dict[str, str] = {}
        self.starred: dict[str, str] = {}
        self.locals: set[str] = set()
        self.declared: set[str] = set()

    def __getitem__(self, name: str) -> str:
        scope: AliasScope | None = self
        while scope is not None:
            if name in scope.explicit:
                return scope.explicit[name]
            if name in scope.locals and name not in scope.declared:
                return "<local>"
            if name in scope.starred:
                return scope.starred[name]
            scope = scope.parent
        raise KeyError(name)

    def __iter__(self) -> Iterator[str]:
        seen: set[str] = set()
        scope: AliasScope | None = self
        while scope is not None:
            for name in sorted(scope.explicit.keys() | scope.starred.keys() |
                               (scope.locals - scope.declared)):
                if name not in seen:
                    seen.add(name)
                    yield name
            scope = scope.parent

    def __len__(self) -> int:
        return sum(1 for _ in self)


def lexical_parent(scope: AliasScope) -> AliasScope:
    """Functions and comprehensions do not close over a class namespace."""
    while scope.class_scope and scope.parent is not None:
        scope = scope.parent
    return scope


def _bind_star(scope: AliasScope, module: str, risky: frozenset[str]) -> None:
    """Expose only public, direct members of the imported module."""
    prefix = module + "."
    for name in sorted(risky):
        suffix = name[len(prefix):]
        if name.startswith(prefix) and "." not in suffix and not suffix.startswith("_"):
            scope.starred[suffix] = name


def _bind_from(scope: AliasScope, node: ast.ImportFrom, risky: frozenset[str]) -> None:
    for alias in node.names:
        if alias.name != "*":
            local = alias.asname or alias.name
            if node.level or not node.module:
                scope.explicit[local] = "<relative>"
            else:
                scope.explicit[local] = f"{node.module}.{alias.name}"
        elif not node.level and node.module:
            _bind_star(scope, node.module, risky)


def bind_import(scope: AliasScope, node: ast.Import | ast.ImportFrom,
                risky: frozenset[str]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            scope.explicit[local] = alias.name if alias.asname else local
    else:
        _bind_from(scope, node, risky)


def bind_node(scope: AliasScope, node: ast.AST, risky: frozenset[str]) -> None:
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        bind_import(scope, node, risky)
    elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        scope.locals.add(node.id)
    elif isinstance(node, (*FUNCTIONS, ast.ClassDef)):
        scope.locals.add(node.name)
    elif isinstance(node, (ast.Global, ast.Nonlocal)):
        scope.declared.update(node.names)
    elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
        scope.locals.add(node.name)
    elif isinstance(node, ast.MatchMapping) and node.rest:
        scope.locals.add(node.rest)


def bind_parameters(scope: AliasScope, args: ast.arguments) -> None:
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if arg is not None:
            scope.locals.add(arg.arg)


def _comprehension_children(
    node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp, scope: AliasScope,
) -> Iterator[tuple[ast.AST, AliasScope]]:
    inner = AliasScope(lexical_parent(scope))
    first = node.generators[0]
    # The first iterable is evaluated in the surrounding scope.
    for child in ast.iter_child_nodes(node):
        if child is first:
            yield first.iter, scope
            yield first.target, inner
            for condition in first.ifs:
                yield condition, inner
        else:
            yield child, inner


def scoped_children(node: ast.AST, scope: AliasScope):
    """Yield children with their evaluation scope, without copying alias maps."""
    if isinstance(node, (*FUNCTIONS, ast.Lambda, ast.ClassDef)):
        inner = AliasScope(lexical_parent(scope), class_scope=isinstance(node, ast.ClassDef))
        if isinstance(node, (*FUNCTIONS, ast.Lambda)):
            bind_parameters(inner, node.args)
        body: list[ast.AST] = [node.body] if isinstance(node, ast.Lambda) else list(node.body)
        body_ids = {id(child) for child in body}
        for child in ast.iter_child_nodes(node):
            yield child, inner if id(child) in body_ids else scope
        return
    if isinstance(node, COMPREHENSIONS):
        yield from _comprehension_children(node, scope)
        return
    for child in ast.iter_child_nodes(node):
        yield child, scope


def index_aliases(tree: ast.AST, risky: frozenset[str]) -> tuple[AliasScope, dict[ast.AST, AliasScope]]:
    """Associate AST nodes with lexical scopes and collect import/binding facts."""
    root = AliasScope()
    by_node = {}
    stack = [(tree, root)]
    while stack:
        node, scope = stack.pop()
        by_node[node] = scope
        bind_node(scope, node, risky)
        stack.extend(reversed(list(scoped_children(node, scope))))
    return root, by_node
