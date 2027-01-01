"""Connect pinned dependency auditing to the injected reader and runner."""
from functools import partial
from pathlib import Path

from ..application.dependency_audit import audit_inventory
from ..domain.models import Report
from ..domain.ports import InventoryReader, ProcessRunner
from .advisories import lookup_advisories


class PinnedDependencyAudit:
    def __init__(self, runner: ProcessRunner, reader: InventoryReader):
        self.runner = runner
        self.reader = reader

    def run(self, report: Report, root: Path, relative: str) -> Report:
        return audit_inventory(report, root, relative, self.reader,
                               partial(lookup_advisories, runner=self.runner))
