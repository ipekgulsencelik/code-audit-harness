"""Merge module-graph evidence into a report; sources arrive in memory."""
from dataclasses import replace
from typing import Mapping

from ..domain.models import Report, ordered
from ..domain.module_graph import GraphPolicy, analyze_graph


def merge_graph(report: Report, sources: Mapping[str, bytes] | None, policy: GraphPolicy, *,
                design_checks: bool = False) -> Report:
    """``sources`` is None when the snapshot could not be read completely."""
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    try:
        if sources is None:
            raise ValueError("Incomplete source snapshot.")
        findings = analyze_graph(sources, policy, design_checks=design_checks)
        statuses["module-graph"] = "completed"
        return replace(report, findings=ordered((*report.findings, *findings)), engine_status=tuple(statuses.items()))
    except (OSError, ValueError, SyntaxError, LookupError, RecursionError):
        statuses["module-graph"] = "incomplete"
        return replace(report, errors=(*report.errors, "module-graph: source indexing or parsing failed."),
                       engine_status=tuple(statuses.items()))
