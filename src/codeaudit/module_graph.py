"""Static local module graph with an explicitly supplied trusted policy."""
import ast
from dataclasses import dataclass, replace
import io
import json
from pathlib import Path, PurePosixPath
import re
import tokenize

from .models import Finding, Report, Severity


@dataclass(frozen=True)
class GraphPolicy:
    package: str
    source_root: str
    forbidden: tuple[tuple[str, str], ...] = ()


def valid_module(name):
    return isinstance(name, str) and all(part.isidentifier() for part in name.split("."))


def load_policy(path: Path) -> GraphPolicy:
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Policy too large.")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) - {"package", "source_root", "forbidden"}:
        raise ValueError("Invalid graph policy.")
    package = data["package"]
    root = data.get("source_root", ".")
    if not valid_module(package) or "." in package:
        raise ValueError("Expected one top-level package.")
    if (not isinstance(root, str) or not root or "\\" in root or
            PurePosixPath(root).is_absolute() or ".." in PurePosixPath(root).parts or ":" in root):
        raise ValueError("Invalid relative source root.")
    forbidden = data.get("forbidden", [])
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
    return GraphPolicy(package, root, tuple(sorted(set(edges))))


def within(name, prefix):
    return name == prefix or name.startswith(prefix + ".")


def index_modules(files, policy):
    root = PurePosixPath(policy.source_root)
    modules = {}
    packages = set()
    for file in sorted(files):
        path = PurePosixPath(file)
        if not path.is_relative_to(root):
            continue
        parts = list(path.relative_to(root).parts)
        if len(parts) < 2 or parts[0] != policy.package or path.suffix != ".py":
            continue
        if parts[-1] == "__init__.py":
            name = ".".join(parts[:-1])
            packages.add(name)
        else:
            name = ".".join((*parts[:-1], path.stem))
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
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if not isinstance(node, ast.ImportFrom):
        return []
    prefix = node.module or ""
    if node.level:
        parts = module.split(".") if is_package else module.split(".")[:-1]
        if node.level > len(parts):
            return [None]
        parts = parts[:len(parts) - node.level + 1]
        prefix = ".".join(parts + ([prefix] if prefix else []))
    if not prefix:
        return [None]
    # from pkg import symbol can refer to an attribute, not necessarily a module.
    # Only add child edges when a child module is actually indexed.
    children = [prefix + "." + a.name for a in node.names
                if prefix + "." + a.name in known]
    return [prefix, *children]


def cyclic_components(graph):
    """Iterative Kosaraju SCC, avoiding recursive traversal depth limits."""
    visited = set()
    order = []
    for start in sorted(graph):
        if start in visited:
            continue
        stack = [(start, False)]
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
    reverse = {name: set() for name in graph}
    for source, targets in graph.items():
        for target in targets:
            reverse[target].add(source)
    visited.clear()
    components = []
    for start in reversed(order):
        if start in visited:
            continue
        members = set()
        stack = [start]
        while stack:
            node = stack.pop()
            if node in visited:
                continue
            visited.add(node)
            members.add(node)
            stack.extend(reverse[node] - visited)
        if len(members) > 1 or start in graph[start]:
            components.append(tuple(sorted(members)))
    return sorted(components)


def analyze_graph(source: Path, files: set[str], policy: GraphPolicy):
    modules, packages = index_modules(files, policy)
    known = set(modules) | packages
    graph = {name: set() for name in modules}
    findings = []
    for module, filename in sorted(modules.items()):
        data = (source / filename).read_bytes()
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        tree = ast.parse(data.decode(encoding), filename=filename)
        is_package = PurePosixPath(filename).name == "__init__.py"
        for node in ast.walk(tree):
            for target in import_targets(node, module, is_package, known):
                if target is None or (within(target, policy.package) and target not in known):
                    findings.append(Finding("MOD001", Severity.HIGH, filename, node.lineno,
                                            "Explicit local module import cannot be resolved.",
                                            "Check the declared package layout and correct the import."))
                if target is None:
                    continue
                if any(within(module, a) and within(target, b) for a, b in policy.forbidden):
                    findings.append(Finding("ARC002", Severity.HIGH, filename, node.lineno,
                                            "Import violates an explicit architecture policy.",
                                            "Remove the forbidden dependency or review the trusted policy."))
                # Package initializers routinely import their own children.
                # Exclude self edges, but keep other explicit module edges.
                if target in graph and target != module:
                    graph[module].add(target)
    for members in cyclic_components(graph):
        findings.append(Finding("ARC003", Severity.MEDIUM, modules[members[0]], 1,
                                "Static import graph contains a cycle: " + ", ".join(members),
                                "Review the dependency cycle; extract a shared abstraction if needed."))
    return sorted(set(findings), key=lambda f: (f.path, f.line, f.rule, f.message))


def merge_graph(report: Report, source: Path, files: set[str], policy: GraphPolicy) -> Report:
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    try:
        findings = analyze_graph(source, files, policy)
        statuses["module-graph"] = "completed"
        merged = sorted((*report.findings, *findings),
                        key=lambda f: (-int(f.severity), f.path, f.line, f.rule, f.message))
        return replace(report, findings=tuple(merged), engine_status=tuple(statuses.items()))
    except (OSError, ValueError, SyntaxError, LookupError, RecursionError):
        statuses["module-graph"] = "incomplete"
        return replace(report, errors=(*report.errors, "module-graph: source indexing or parsing failed."),
                       engine_status=tuple(statuses.items()))
