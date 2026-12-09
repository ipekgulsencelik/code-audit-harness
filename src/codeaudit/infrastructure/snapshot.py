"""Bounded Python-only source copy."""
import os
from pathlib import Path

from ..domain.ports import EngineError
from ..scanner import MAX_BYTES, SKIP

MAX_TOTAL = 32_000_000
MAX_FILES = 4000


def snapshot(root: Path, destination: Path) -> set[str]:
    files = set()
    total = 0
    def walk_error(exc):
        raise EngineError("Snapshot traversal failed.") from exc

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        if any((Path(directory) / d).is_symlink() for d in dirs):
            raise EngineError("Snapshot includes a symlink directory.")
        for name in sorted(names):
            if not name.endswith(".py"):
                continue
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                raise EngineError("Snapshot includes non-regular Python file.")
            with path.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            total += len(data)
            if len(data) > MAX_BYTES or total > MAX_TOTAL or len(files) >= MAX_FILES:
                raise EngineError("Snapshot resource limit exceeded.")
            relative = path.relative_to(root)
            out = destination / relative
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            files.add(relative.as_posix())
    if not files:
        raise EngineError("No Python files in snapshot.")
    return files


