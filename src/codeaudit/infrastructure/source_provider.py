"""Filesystem source adapter for stable, trusted-to-read directory trees."""
import os
from pathlib import Path
from typing import Iterator

from ..domain.limits import MAX_BYTES
from ..domain.ports import SourceError, SourceFile

SKIP = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__",
                  ".tox", ".nox", "build", "dist", ".mypy_cache",
                  ".pytest_cache", ".ruff_cache"})


class FilesystemSourceProvider:
    def __init__(self, root: Path):
        self.root = root

    def entries(self) -> Iterator[SourceFile | SourceError]:
        if not self.root.is_dir():
            yield SourceError("Audit target must be an existing directory.")
            return
        root = self.root.resolve()
        pending: list[SourceError] = []

        def walk_error(exc: OSError) -> None:
            pending.append(SourceError(f"Directory traversal failed ({type(exc).__name__})."))

        for directory, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=walk_error):
            yield from pending
            pending.clear()
            kept = []
            for name in sorted(dirs):
                if name in SKIP:
                    continue
                path = Path(directory) / name
                if path.is_symlink():
                    yield SourceError(f"{path.relative_to(root).as_posix()}: symbolic-link directory skipped.")
                else:
                    kept.append(name)
            dirs[:] = kept
            for name in sorted(files):
                if not name.endswith(".py"):
                    continue
                path = Path(directory) / name
                relative = path.relative_to(root).as_posix()
                try:
                    if path.is_symlink() or not path.is_file():
                        yield SourceError(f"{relative}: symbolic link or non-regular Python file skipped.")
                        continue
                    if path.stat().st_size > MAX_BYTES:
                        yield SourceError(f"{relative}: file exceeds {MAX_BYTES} byte limit.")
                        continue
                    with path.open("rb") as stream:
                        data = stream.read(MAX_BYTES + 1)
                    if len(data) > MAX_BYTES:
                        yield SourceError(f"{relative}: file exceeds {MAX_BYTES} byte limit.")
                    else:
                        yield SourceFile(relative, data)
                except OSError as exc:
                    yield SourceError(f"{relative}: unable to analyze ({type(exc).__name__}).")
        yield from pending
