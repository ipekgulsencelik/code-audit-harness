"""Small structural contracts for independent verification components."""
from dataclasses import dataclass
from pathlib import Path
from typing import ContextManager, Iterable, Protocol

from .models import Finding


class EngineError(Exception):
    """An engine could not produce reliable evidence."""


@dataclass(frozen=True)
class AuditContext:
    cwd: Path
    files: frozenset[str]


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: str


class ProcessRunner(Protocol):
    def run(self, module: str, args: tuple[str, ...], cwd: Path) -> ProcessResult:
        ...


class AuditEngine(Protocol):
    @property
    def name(self) -> str:
        ...

    def analyze(self, context: AuditContext) -> tuple[Finding, ...]:
        """Return normalized findings or raise EngineError on incomplete evidence."""
        ...


class GitAuditError(Exception):
    """Committed snapshot evidence is unavailable."""


class GitSnapshotReader(Protocol):
    def commit(self, ref: str) -> str:
        ...

    def tree(self, commit: str) -> dict[str, tuple[str, str, str]]:
        ...

    def blob_size(self, oid: str) -> int:
        ...

    def blob(self, oid: str) -> bytes:
        ...


class InventoryReader(Protocol):
    def __call__(self, root: Path, relative: str) -> dict[str, str]:
        ...


class AdvisoryLookup(Protocol):
    def __call__(self, pins: dict[str, str], path: str) -> list[Finding]:
        ...


@dataclass(frozen=True)
class SourceFile:
    path: str
    data: bytes


@dataclass(frozen=True)
class SourceError:
    message: str


class SourceProvider(Protocol):
    def entries(self) -> Iterable[SourceFile | SourceError]:
        """Yield bounded source files or explicit read errors, never execute source."""
        ...


@dataclass(frozen=True)
class Snapshot:
    """A bounded, Python-only copy of the audit target."""
    context: AuditContext
    provider: SourceProvider


class SnapshotFactory(Protocol):
    def __call__(self, root: Path) -> ContextManager[Snapshot]:
        """Create a snapshot of the readable sources.

        Unreadable entries are replayed by the snapshot provider as
        ``SourceError``; raise EngineError or OSError when no usable snapshot
        can be built (no readable Python file, resource limits, I/O failure).
        """
        ...
