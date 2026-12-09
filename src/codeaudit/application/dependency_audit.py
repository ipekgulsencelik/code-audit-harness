"""Aggregate advisory evidence without selecting a concrete provider."""
from dataclasses import replace
from pathlib import Path

from ..domain.models import Report
from ..domain.ports import AdvisoryLookup, EngineError, InventoryReader


def audit_inventory(report: Report, root: Path, relative: str,
                    reader: InventoryReader, advisory: AdvisoryLookup) -> Report:
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    try:
        pins = reader(root, relative)
        findings = advisory(pins, Path(relative).as_posix())
        statuses["pip-audit"] = "completed"
        merged = sorted((*report.findings, *findings),
                        key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
        return replace(report, findings=tuple(merged), engine_status=tuple(statuses.items()))
    except (OSError, EngineError, ValueError, KeyError, TypeError, AttributeError):
        statuses["pip-audit"] = "incomplete"
        return replace(report, errors=(*report.errors, "pip-audit: invalid inventory or incomplete advisory lookup."),
                       engine_status=tuple(statuses.items()))
