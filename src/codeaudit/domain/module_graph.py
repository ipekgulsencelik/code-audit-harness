"""Static local module graph and architecture policy model. No I/O."""
import ast
from dataclasses import dataclass
import io
from pathlib import PurePosixPath
import tokenize
from typing import Iterator, Mapping

from .models import Finding, Severity
from .graph_intelligence import fan_out_findings

MAX_POLICY_BYTES = 65536


@dataclass(frozen=True)
class GraphPolicy:
    """Trusted architecture policy: the package, its source root and forbidden edges."""
    package: str
    source_root: str
    forbidden: tuple[tuple[str, str], ...] = ()


def valid_module(name):
    """Whether ``name`` is a dotted sequence of Python identifiers."""
    return isinstance(name, str) and all(part.isidentifier() for part in name.split("."))


def parse_policy(data: object) -> GraphPolicy:
    """Validate a decoded JSON policy document."""
    if not isinstance(data, dict) or set(data) - {"package", "source_root", "forbidden"}:
        raise ValueError("Invalid graph policy.")
    package = data["package"]
    root = data.get("source_root", ".")
    if not valid_module(package) or "." in package:
        raise ValueError("Expected one top-level package.")
    _validate_source_root(root)
    forbidden = data.get("forbidden", [])
    edges = _parse_edges(forbidden, package)
    return GraphPolicy(package, root, tuple(sorted(set(edges))))


def within(name, prefix):
    """Whether module ``name`` is ``prefix`` or inside it."""
    return name == prefix or name.startswith(prefix + ".")


def index_modules(files, policy):
    """Map module names of the declared package to files, plus all package names.

    Raises ValueError on an ambiguous layout or when no module is found.
    """
    root = PurePosixPath(policy.source_root)
    modules = {}
    packages = set()
    for file in sorted(files):
        path = PurePosixPath(file)
        name = _module_name(path, root, policy.package)
        if name is None:
            continue
        if path.name == "__init__.py":
            packages.add(name)
        if not valid_module(name):
            continue
        if name in modules:
            raise ValueError("Ambiguous module layout.")
        modules[name] = file
    if not modules:
        raise ValueError("No modules found for declared package.")
    # Namespace package prefixes are valid import targets.
    for name in modules:
        parts = name.split(".")
        packages.update(".".join(parts[:i]) for i in range(1, len(parts)))
    return modules, packages


def import_targets(node, module, is_package, known):
    """Absolute modules imported by one node; None marks an unresolvable relative import."""
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if not isinstance(node, ast.ImportFrom):
        return []
    prefix = _import_prefix(node, module, is_package)
    if not prefix:
        return [None]
    # from pkg import symbol can refer to an attribute, not necessarily a module.
    # Only add child edges when a child module is actually indexed.
    children = [prefix + "." + a.name for a in node.names
                if prefix + "." + a.name in known]
    return [prefix, *children]


def cyclic_components(graph: Mapping[str, set[str]]) -> list[tuple[str, ...]]:
    """Iterative Kosaraju SCC, avoiding recursive traversal depth limits."""
    order = _finish_order(graph)
    reverse: dict[str, set[str]] = {name: set() for name in graph}
    for source, targets in graph.items():
        for target in targets:
            reverse[target].add(source)
    visited: set[str] = set()
    components: list[tuple[str, ...]] = []
    for start in reversed(order):
        if start in visited:
            continue
        members: set[str] = set()
        pending = [start]
        while pending:
            node = pending.pop()
            if node in visited:
                continue
            visited.add(node)
            members.add(node)
            pending.extend(reverse[node] - visited)
        if len(members) > 1 or start in graph[start]:
            components.append(tuple(sorted(members)))
    return sorted(components)


def analyze_graph(sources: Mapping[str, bytes], policy: GraphPolicy, *,
                  design_checks: bool = False) -> list[Finding]:
    """Analyze in-memory Python sources keyed by snapshot-relative path."""
    modules, packages = index_modules(set(sources), policy)
    known = set(modules) | packages
    graph: dict[str, set[str]] = {name: set() for name in modules}
    findings = []
    for module, filename in sorted(modules.items()):
        for line, target in _imports(sources[filename], filename, module, known):
            findings.extend(_import_findings(module, filename, line, target, known, policy))
            # Package initializers routinely import their own children.
            if target is not None and target in graph and target != module:
                graph[module].add(target)
    for members in cyclic_components(graph):
        findings.append(Finding("ARC003", Severity.MEDIUM, modules[members[0]], 1,
                                "Static import graph contains a cycle: " + ", ".join(members),
                                "Review the dependency cycle; extract a shared abstraction if needed."))
    if design_checks:
        findings.extend(fan_out_findings(graph, modules))
    return sorted(set(findings), key=lambda f: (f.path, f.line, f.rule, f.message))


def _validate_source_root(root: object) -> None:
    if (not isinstance(root, str) or not root or "\\" in root or
            PurePosixPath(root).is_absolute() or ".." in PurePosixPath(root).parts or ":" in root):
        raise ValueError("Invalid relative source root.")


def _parse_edges(forbidden: object, package: str) -> list[tuple[str, str]]:
    if not isinstance(forbidden, list) or len(forbidden) > 100:
        raise ValueError("Invalid forbidden edges.")
    edges = []
    for item in forbidden:
        if not isinstance(item, dict) or set(item) != {"from", "to"}:
            raise ValueError("Invalid forbidden edge.")
        a, b = item["from"], item["to"]
        if not valid_module(a) or not valid_module(b) or not within(a, package):
            raise ValueError("Invalid forbidden module prefix.")
        edges.append((a, b))
    return edges


def _module_name(path: PurePosixPath, root: PurePosixPath, package: str) -> str | None:
    if not path.is_relative_to(root):
        return None
    parts = path.relative_to(root).parts
    if len(parts) < 2 or parts[0] != package or path.suffix != ".py":
        return None
    if path.name == "__init__.py":
        return ".".join(parts[:-1])
    return ".".join((*parts[:-1], path.stem))


def _import_prefix(node: ast.ImportFrom, module: str, is_package: bool) -> str | None:
    prefix = node.module or ""
    if node.level:
        parts = module.split(".") if is_package else module.split(".")[:-1]
        if node.level > len(parts):
            return None
        parts = parts[:len(parts) - node.level + 1]
        prefix = ".".join(parts + ([prefix] if prefix else []))
    return prefix


def _finish_order(graph: Mapping[str, set[str]]) -> list[str]:
    visited: set[str] = set()
    order: list[str] = []
    for start in sorted(graph):
        if start in visited:
            continue
        stack: list[tuple[str, bool]] = [(start, False)]
        while stack:
            node, finish = stack.pop()
            if finish:
                order.append(node)
                continue
            if node in visited:
                continue
            visited.add(node)
            stack.append((node, True))
            stack.extend((n, False) for n in sorted(graph[node], reverse=True) if n not in visited)
    return order


def _imports(data: bytes, filename: str, module: str, known: set[str]) -> Iterator[tuple[int, str | None]]:
    """Yield source lines and resolved targets, including unresolved relative imports."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    tree = ast.parse(data.decode(encoding), filename=filename)
    is_package = PurePosixPath(filename).name == "__init__.py"
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for target in import_targets(node, module, is_package, known):
            yield node.lineno, target


def _import_findings(module: str, filename: str, line: int, target: str | None,
                     known: set[str], policy: GraphPolicy) -> list[Finding]:
    findings = []
    if target is None or (within(target, policy.package) and target not in known):
        findings.append(Finding("MOD001", Severity.HIGH, filename, line,
                                "Explicit local module import cannot be resolved.",
                                "Check the declared package layout and correct the import."))
    if target is None:
        return findings
    if any(within(module, a) and within(target, b) for a, b in policy.forbidden):
        findings.append(Finding("ARC002", Severity.HIGH, filename, line,
                                "Import violates an explicit architecture policy.",
                                "Remove the forbidden dependency or review the trusted policy."))
    return findings
