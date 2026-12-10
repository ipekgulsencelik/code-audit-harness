"""Bounded Python-only source copy using the same filesystem policy."""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import tempfile
from typing import Iterator

from ..domain.ports import AuditContext, EngineError, Snapshot, SourceError, SourceFile, SourceProvider
from .source_provider import FilesystemSourceProvider

MAX_TOTAL = 32_000_000
MAX_FILES = 4000


def snapshot(root: Path, destination: Path, errors: list[SourceError] | None = None) -> set[str]:
    """Copy readable Python sources from ``root`` into ``destination``.

    Without ``errors``, any unreadable entry aborts the snapshot. With a list,
    unreadable entries (symbolic links, oversized or unreadable files) are
    collected there and skipped, so evidence from the readable files is kept
    and the caller can still report the run as incomplete.
    """
    files: set[str] = set()
    total = 0
    for entry in FilesystemSourceProvider(root).entries():
        if isinstance(entry, SourceError):
            if errors is None:
                raise EngineError(f"Snapshot source read failed: {entry.message}")
            errors.append(entry)
            continue
        total += len(entry.data)
        if total > MAX_TOTAL or len(files) >= MAX_FILES:
            raise EngineError("Snapshot resource limit exceeded.")
        out = destination / entry.path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(entry.data)
        files.add(entry.path)
    if not files:
        detail = f": {errors[0].message}" if errors else ""
        raise EngineError(f"No Python files in snapshot{detail}")
    return files


@dataclass(frozen=True)
class SnapshotSource:
    """Snapshot entries followed by the source errors found while copying."""
    copy: SourceProvider
    errors: tuple[SourceError, ...]

    def entries(self) -> Iterator[SourceFile | SourceError]:
        yield from self.copy.entries()
        yield from self.errors


@contextmanager
def temporary_snapshot(root: Path) -> Iterator[Snapshot]:
    """SnapshotFactory: copy ``root`` into a temporary ``source`` directory.

    Unreadable source entries do not discard the readable files: they are
    replayed as ``SourceError`` evidence by the snapshot provider, so blocking
    findings still fail the run and missing input still makes it incomplete.
    """
    with tempfile.TemporaryDirectory(prefix="codeaudit-") as temp:
        cwd = Path(temp)
        source = cwd / "source"
        source.mkdir()
        errors: list[SourceError] = []
        files = snapshot(root.resolve(), source, errors)
        provider = SnapshotSource(FilesystemSourceProvider(source), tuple(errors))
        yield Snapshot(AuditContext(cwd, frozenset(files)), provider)
