"""Explicit concrete infrastructure construction review; no runtime imports."""
import ast
from typing import Iterator, Mapping

from .alias_scopes import index_aliases

# Deliberate allowlist, not a guess based on class or variable naming.
_CLIENT_FACTORIES = frozenset({
    "requests.Session", "requests.sessions.Session",
    "httpx.Client", "httpx.AsyncClient",
    "sqlite3.connect", "psycopg.connect",
    "sqlalchemy.create_engine", "redis.Redis",
    "boto3.client", "boto3.resource",
})


def _imported_name(node: ast.AST, aliases: Mapping[str, str]) -> str:
    """Resolve explicit absolute import bindings and simple attribute chains."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    root = aliases.get(node.id, "")
    return ".".join([root, *reversed(parts)]) if root else ""


def client_construction_signals(tree: ast.AST) -> Iterator[tuple[str, int]]:
    """Find direct calls to known factories using the lexical alias index."""
    _, by_node = index_aliases(tree, frozenset())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _imported_name(node.func, by_node[node.func])
            if name in _CLIENT_FACTORIES:
                yield "concrete_dependency", node.lineno
