"""Compatibility exports for the module graph (now split across layers)."""
from pathlib import Path

from .application.graph_audit import merge_graph as merge_sources
from .domain.models import Finding, Report
from .domain.module_graph import (
    GraphPolicy, valid_module, parse_policy, within, index_modules, import_targets,
    cyclic_components, analyze_graph as analyze_sources,
)
from .infrastructure.graph_policy import load_policy

__all__ = ["GraphPolicy", "valid_module", "parse_policy", "load_policy", "within", "index_modules",
           "import_targets", "cyclic_components", "analyze_graph", "merge_graph"]


def read_sources(source: Path, files: set[str]) -> dict[str, bytes]:
    return {name: (source / name).read_bytes() for name in sorted(files)}


def analyze_graph(source: Path, files: set[str], policy: GraphPolicy) -> list[Finding]:
    return analyze_sources(read_sources(source, files), policy)


def merge_graph(report: Report, source: Path, files: set[str], policy: GraphPolicy) -> Report:
    try:
        sources: dict[str, bytes] | None = read_sources(source, files)
    except OSError:
        sources = None
    return merge_sources(report, sources, policy)
