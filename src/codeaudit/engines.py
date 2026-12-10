"""Backward-compatible entry points; delegate static tool strategy to the registry."""
from dataclasses import replace
from pathlib import Path
import tempfile

from .application.verification import EngineRegistry, run_verification
from .bootstrap import default_registry
from .domain.ports import AuditContext, EngineError
from .infrastructure.snapshot import snapshot
from .infrastructure.static_tools import parse_mypy
from .models import Finding, Report, Severity
from .module_graph import GraphPolicy, merge_graph
from .scanner import scan

ENGINES = default_registry().names


def parse(engine: str, output: str, cwd: Path, files: set[str]) -> list[Finding]:
    # Compatibility API for existing parser clients.
    from .infrastructure.static_tools import parse_ruff, parse_bandit
    parsers = {"ruff": parse_ruff, "bandit": parse_bandit, "mypy": parse_mypy}
    return parsers[engine](output, cwd, files)


def run_engine(engine: str, cwd: Path, files: set[str]) -> list[Finding]:
    return list(default_registry().get(engine).analyze(AuditContext(cwd, frozenset(files))))


def verify(root: Path, severity: Severity, require_tests: bool, engines: tuple[str, ...],
           design_checks: bool = False, graph_policy: GraphPolicy | None = None,
           *, registry: EngineRegistry | None = None) -> Report:
    if registry is None:
        registry = default_registry()
    for engine in engines:
        registry.get(engine)
    try:
        with tempfile.TemporaryDirectory(prefix="codeaudit-") as temp:
            cwd = Path(temp)
            source = cwd / "source"
            source.mkdir()
            files = snapshot(root.resolve(), source)
            report = scan(source, severity, require_tests, design_checks)
            report = run_verification(replace(report, scope="python-snapshot"),
                                      AuditContext(cwd, frozenset(files)), registry, engines)
            return merge_graph(report, source, files, graph_policy) if graph_policy is not None else report
    except (EngineError, OSError) as exc:
        names = ("builtin", *dict.fromkeys(engines), *(("module-graph",) if graph_policy is not None else ()))
        # EngineError messages are harness-authored (with relative paths); OS
        # error text can contain absolute local paths, so only its type is kept.
        detail = str(exc) if isinstance(exc, EngineError) and str(exc) else type(exc).__name__
        return Report((), (f"Cannot build Python snapshot: {detail}",),
                      0, severity, scope="python-snapshot",
                      engine_status=tuple((name, "incomplete") for name in names))
