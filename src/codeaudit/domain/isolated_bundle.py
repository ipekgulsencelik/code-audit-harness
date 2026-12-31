"""Bounded immutable Python-only bundle inventory for future execution."""
from dataclasses import dataclass
import re

from .isolated_tests import MAX_TEST_CASES
from .limits import MAX_BYTES
from .ports import SourceFile

MAX_BUNDLE_FILES = 4000
MAX_BUNDLE_BYTES = 32_000_000
MAX_PATH_BYTES = 240
MAX_CASE_ID_BYTES = 240
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}")
_CASE_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,239}")


def _valid_path(path: object) -> bool:
    if type(path) is not str or not 1 <= len(path) <= MAX_PATH_BYTES:
        return False
    return (path.endswith(".py") and all(_COMPONENT.fullmatch(part) is not None
                                         and not part.endswith(".")
                                         for part in path.split("/")))


def _register_bundle_path(path: str, paths: set[str], directories: dict[str, str]) -> None:
    """Keep file paths and directory prefixes distinct and case-consistent."""
    key = path.lower()
    if key in paths or key in directories:
        raise ValueError("Duplicate or conflicting bundle path.")
    parts = path.split("/")
    for length in range(1, len(parts)):
        parent = "/".join(parts[:length])
        folded = parent.lower()
        if folded in paths or directories.get(folded, parent) != parent:
            raise ValueError("Conflicting bundle directory.")
        directories[folded] = parent
    paths.add(key)


def _validate_files(files: tuple[SourceFile, ...]) -> None:
    if type(files) is not tuple or not 1 <= len(files) <= MAX_BUNDLE_FILES:
        raise ValueError("Invalid bundle file inventory.")
    total = 0
    paths: set[str] = set()
    directories: dict[str, str] = {}
    for file in files:
        if (type(file) is not SourceFile or not _valid_path(file.path)
                or type(file.data) is not bytes or len(file.data) > MAX_BYTES):
            raise ValueError("Invalid bundle file.")
        total += len(file.data)
        if total > MAX_BUNDLE_BYTES:
            raise ValueError("Bundle byte limit exceeded.")
        _register_bundle_path(file.path, paths, directories)


@dataclass(frozen=True)
class TargetBundle:
    """Canonical inventory is derived from immutable bytes, not a filesystem."""
    files: tuple[SourceFile, ...]

    def __post_init__(self) -> None:
        _validate_files(self.files)


@dataclass(frozen=True)
class TestSuiteBundle:
    """Expected case IDs must originate from an independently trusted suite."""
    files: tuple[SourceFile, ...]
    case_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        _validate_files(self.files)
        if type(self.case_ids) is not tuple or not 1 <= len(self.case_ids) <= MAX_TEST_CASES:
            raise ValueError("Invalid test case inventory.")
        seen: set[str] = set()
        for case in self.case_ids:
            if (type(case) is not str or not 1 <= len(case) <= MAX_CASE_ID_BYTES
                    or _CASE_ID.fullmatch(case) is None or case in seen):
                raise ValueError("Invalid or duplicate test case ID.")
            seen.add(case)
