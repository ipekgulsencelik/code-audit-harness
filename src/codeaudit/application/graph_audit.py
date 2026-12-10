"""Merge module-graph evidence into a report; sources arrive in memory."""
from dataclasses import replace
from typing import Mapping

from ..domain.models import Report
from ..domain.module_graph import GraphPolicy, analyze_graph


def merge_graph(report: Report, sources: Mapping[str, bytes] | None, policy: GraphPolicy) -> Report:
    """``sources`` is None when the snapshot could not be read completely."""
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    try:
        if sources is None:
            raise ValueError("Incomplete source snapshot.")
        findings = analyze_graph(sources, policy)
        statuses["module-graph"] = "completed"
        merged = sorted((*report.findings, *findings),
                        key=lambda f: (-int(f.severity), f.path, f.line, f.rule, f.message))
        return replace(report, findings=tuple(merged), engine_status=tuple(statuses.items()))
    except (OSError, ValueError, SyntaxError, LookupError, RecursionError):
        statuses["module-graph"] = "incomplete"
        return replace(report, errors=(*report.errors, "module-graph: source indexing or parsing failed."),
                       engine_status=tuple(statuses.items()))
