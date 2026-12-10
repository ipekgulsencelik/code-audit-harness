"""Bounded Python-only source copy using the same filesystem policy."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
from typing import Iterator

from ..domain.ports import AuditContext, EngineError, Snapshot, SourceError
from .source_provider import FilesystemSourceProvider

MAX_TOTAL = 32_000_000
MAX_FILES = 4000


def snapshot(root: Path, destination: Path) -> set[str]:
    files: set[str] = set()
    total = 0
    for entry in FilesystemSourceProvider(root).entries():
        if isinstance(entry, SourceError):
            raise EngineError(f"Snapshot source read failed: {entry.message}")
        total += len(entry.data)
        if total > MAX_TOTAL or len(files) >= MAX_FILES:
            raise EngineError("Snapshot resource limit exceeded.")
        out = destination / entry.path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(entry.data)
        files.add(entry.path)
    if not files:
        raise EngineError("No Python files in snapshot.")
    return files


@contextmanager
def temporary_snapshot(root: Path) -> Iterator[Snapshot]:
    """SnapshotFactory: copy ``root`` into a temporary ``source`` directory."""
    with tempfile.TemporaryDirectory(prefix="codeaudit-") as temp:
        cwd = Path(temp)
        source = cwd / "source"
        source.mkdir()
        files = snapshot(root.resolve(), source)
        yield Snapshot(AuditContext(cwd, frozenset(files)), FilesystemSourceProvider(source))
