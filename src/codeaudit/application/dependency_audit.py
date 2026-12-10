"""Aggregate advisory evidence without selecting a concrete provider."""
from dataclasses import replace
from pathlib import Path

from ..domain.models import Report, ordered
from ..domain.ports import AdvisoryLookup, EngineError, InventoryReader


def audit_inventory(report: Report, root: Path, relative: str,
                    reader: InventoryReader, advisory: AdvisoryLookup) -> Report:
    """Merge advisory findings for the inventory at ``relative`` into ``report``.

    Any read or lookup failure marks ``pip-audit`` incomplete.
    """
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    try:
        pins = reader(root, relative)
        findings = advisory(pins, Path(relative).as_posix())
        statuses["pip-audit"] = "completed"
        return replace(report, findings=ordered((*report.findings, *findings)), engine_status=tuple(statuses.items()))
    except (OSError, EngineError, ValueError, KeyError, TypeError, AttributeError):
        statuses["pip-audit"] = "incomplete"
        return replace(report, errors=(*report.errors, "pip-audit: invalid inventory or incomplete advisory lookup."),
                       engine_status=tuple(statuses.items()))
