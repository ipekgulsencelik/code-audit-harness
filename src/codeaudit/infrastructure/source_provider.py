"""Filesystem source adapter for stable, trusted-to-read directory trees."""
import os
from pathlib import Path
from typing import Iterator

from ..domain.limits import MAX_BYTES
from ..domain.ports import SourceError, SourceFile

# Tool, cache and VCS directories that never hold project source; skipped at any depth.
SKIP_ANYWHERE = frozenset({".git", ".venv", "node_modules", "__pycache__",
                           ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache"})
# Valid Python package names: skipped only at the audit root, so that a nested
# package such as ``app/build`` or ``pkg/dist`` is still audited. A nested
# ``venv`` is skipped only when it is a real virtual environment (pyvenv.cfg).
SKIP_ROOT_ONLY = frozenset({"venv", "build", "dist"})
SKIP = SKIP_ANYWHERE | SKIP_ROOT_ONLY


def skipped(directory: Path, name: str, at_root: bool) -> bool:
    if name in SKIP_ANYWHERE:
        return True
    if name in SKIP_ROOT_ONLY and at_root:
        return True
    return name == "venv" and (directory / name / "pyvenv.cfg").is_file()


def _read_python_source(path: Path, relative: str) -> Iterator[SourceFile | SourceError]:
    """Read one Python file within the bound, or yield a normalized source error."""
    try:
        if path.is_symlink() or not path.is_file():
            yield SourceError(f"{relative}: symbolic link or non-regular Python file skipped.")
            return
        if path.stat().st_size > MAX_BYTES:
            yield SourceError(f"{relative}: file exceeds {MAX_BYTES} byte limit.")
            return
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            yield SourceError(f"{relative}: file exceeds {MAX_BYTES} byte limit.")
        else:
            yield SourceFile(relative, data)
    except OSError as exc:
        yield SourceError(f"{relative}: unable to analyze ({type(exc).__name__}).")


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
            at_root = Path(directory) == root
            for name in sorted(dirs):
                if skipped(Path(directory), name, at_root):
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
                yield from _read_python_source(path, relative)
        yield from pending
