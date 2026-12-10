"""Compatibility entry points for dependency advisory verification."""
from pathlib import Path

from .application.dependency_audit import audit_inventory
from .domain.models import Finding, Report
from .domain.ports import AdvisoryLookup, InventoryReader
from .infrastructure.advisories import (
    PIN, MAX_LOCK_BYTES, canonical, read_pins, parse_advisories, lookup_advisories,
)
from .bootstrap import ADVISORY_TIMEOUT
from .infrastructure.process import LocalProcessRunner

__all__ = ["PIN", "MAX_LOCK_BYTES", "canonical", "read_pins", "parse_advisories",
           "lookup", "audit_dependencies"]


def lookup(pins: dict[str, str], path: str) -> list[Finding]:
    return lookup_advisories(pins, path, LocalProcessRunner(timeout=ADVISORY_TIMEOUT))


def audit_dependencies(report: Report, root: Path, relative: str, *,
                       reader: InventoryReader | None = None,
                       advisory: AdvisoryLookup | None = None) -> Report:
    return audit_inventory(report, root, relative,
                           read_pins if reader is None else reader,
                           lookup if advisory is None else advisory)
