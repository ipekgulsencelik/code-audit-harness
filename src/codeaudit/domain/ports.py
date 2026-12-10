"""Small structural contracts for independent verification components."""
from dataclasses import dataclass
from pathlib import Path
from typing import ContextManager, Iterable, Protocol

from .models import Finding


class EngineError(Exception):
    """An engine could not produce reliable evidence."""


@dataclass(frozen=True)
class AuditContext:
    """Snapshot working directory and the relative Python files an engine may report on."""
    cwd: Path
    files: frozenset[str]


@dataclass(frozen=True)
class ProcessResult:
    """Exit code and decoded standard output of a tool process."""
    returncode: int
    stdout: str


class ProcessRunner(Protocol):
    """Runs a Python tool module with fixed arguments; never through a shell."""
    def run(self, module: str, args: tuple[str, ...], cwd: Path) -> ProcessResult:
        """Run ``python -m module *args`` in ``cwd``; raise EngineError on failure to run."""
        ...


class AuditEngine(Protocol):
    """An independent verification engine selectable with ``--engine``."""
    @property
    def name(self) -> str:
        """Unique engine name used on the command line and in ``engine_status``."""
        ...

    def analyze(self, context: AuditContext) -> tuple[Finding, ...]:
        """Return normalized findings or raise EngineError on incomplete evidence."""
        ...


class GitAuditError(Exception):
    """Committed snapshot evidence is unavailable."""


class GitSnapshotReader(Protocol):
    """Read-only access to committed Git objects."""
    def commit(self, ref: str) -> str:
        """Resolve ``ref`` to a full commit ID."""
        ...

    def tree(self, commit: str) -> dict[str, tuple[str, str, str]]:
        """Map each Python path in ``commit`` to its (mode, type, object ID)."""
        ...

    def blob_size(self, oid: str) -> int:
        """Size in bytes of the blob ``oid``."""
        ...

    def blob(self, oid: str) -> bytes:
        """Content of the blob ``oid``."""
        ...


class InventoryReader(Protocol):
    """Reads a pinned dependency inventory into ``{name: version}``."""
    def __call__(self, root: Path, relative: str) -> dict[str, str]:
        ...


class AdvisoryLookup(Protocol):
    """Looks up known advisories for pinned packages; raises on incomplete evidence."""
    def __call__(self, pins: dict[str, str], path: str) -> list[Finding]:
        ...


@dataclass(frozen=True)
class SourceFile:
    """A readable Python source: normalized relative POSIX path and raw bytes."""
    path: str
    data: bytes


@dataclass(frozen=True)
class SourceError:
    """An input that could not be read; it makes the run incomplete."""
    message: str


class SourceProvider(Protocol):
    """Yields source files and source errors for one audit."""
    def entries(self) -> Iterable[SourceFile | SourceError]:
        """Yield bounded source files or explicit read errors, never execute source."""
        ...


@dataclass(frozen=True)
class Snapshot:
    """A bounded, Python-only copy of the audit target."""
    context: AuditContext
    provider: SourceProvider


class SnapshotFactory(Protocol):
    """Creates a temporary, Python-only snapshot of an audit root."""
    def __call__(self, root: Path) -> ContextManager[Snapshot]:
        """Create a snapshot of the readable sources.

        Unreadable entries are replayed by the snapshot provider as
        ``SourceError``; raise EngineError or OSError when no usable snapshot
        can be built (no readable Python file, resource limits, I/O failure).
        """
        ...
