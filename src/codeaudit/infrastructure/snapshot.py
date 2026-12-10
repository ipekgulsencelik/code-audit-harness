"""Bounded Python-only source copy using the same filesystem policy."""
from pathlib import Path

from ..domain.ports import EngineError, SourceError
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
