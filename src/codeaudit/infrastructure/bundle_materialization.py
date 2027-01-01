"""Private Linux staging of bounded bundle data; never executes source.

Requires a trusted worker without concurrent same-UID writers or mount actors.
File descriptor checks reduce path substitution risk, not a hostile-host proof.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import Iterator

from ..application.bundle_integrity import matches_request
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.ports import SourceFile


class MaterializationError(Exception):
    """The private staged inventory cannot be verified."""


@dataclass(frozen=True)
class PreparedBundles:
    """Temporary owner-private staging root; not a runtime mount or approval."""
    root: Path

    @property
    def target(self) -> Path:
        return self.root / "target"

    @property
    def suite(self) -> Path:
        return self.root / "suite"


def _linux_required() -> None:
    if sys.platform != "linux":
        raise MaterializationError("Linux staging required.")


def _check_directory(fd: int, device: int | None = None) -> int:
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.getuid() or (device is not None and info.st_dev != device)):
        raise MaterializationError("Private staging directory unverified.")
    return info.st_dev


@contextmanager
def _directory(name: str, parent: int | None = None,
               device: int | None = None) -> Iterator[int]:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        _check_directory(fd, device)
        yield fd
    finally:
        os.close(fd)


def _write_file(parent: int, name: str, data: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), 0o400)


def _write_path(parent: int, parts: list[str], data: bytes, device: int) -> None:
    if len(parts) == 1:
        _write_file(parent, parts[0], data)
        return
    try:
        os.mkdir(parts[0], 0o700, dir_fd=parent)
    except FileExistsError:
        # Only an existing owner-private directory on the same device is valid.
        pass
    with _directory(parts[0], parent, device) as child:
        _write_path(child, parts[1:], data, device)


def _expected_children(files: tuple[SourceFile, ...]) -> dict[str, set[str]]:
    inventory: dict[str, set[str]] = {"": set()}
    for file in files:
        parts = file.path.split("/")
        for index, part in enumerate(parts):
            directory = "/".join(parts[:index])
            inventory.setdefault(directory, set()).add(part)
    return inventory


def _check_names(fd: int, expected: set[str]) -> None:
    # Stop on first unknown entry; no unbounded listing or traversal.
    remaining = set(expected)
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name not in remaining:
                raise MaterializationError("Unexpected staging entry.")
            remaining.remove(entry.name)
    if remaining:
        raise MaterializationError("Missing staging entry.")


def _validate_open_file_metadata(info: os.stat_result, prior: os.stat_result,
                                 expected_size: int, device: int) -> None:
    """Require the opened file to match the trusted metadata before reading."""
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_dev != device
            or info.st_ino != prior.st_ino or info.st_dev != prior.st_dev
            or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size != expected_size):
        raise MaterializationError("Staged file metadata unverified.")


def _read_file(parent: int, name: str, expected: bytes, device: int) -> bytes:
    # Reject special files before opening; O_NONBLOCK also bounds FIFO races.
    prior = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(prior.st_mode):
        raise MaterializationError("Non-regular staging entry.")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _validate_open_file_metadata(info, prior, len(expected), device)
        data = stream.read(len(expected) + 1)
        after = os.fstat(stream.fileno())
        # atime can change on read; compare stable metadata instead.
        if (data != expected or after.st_mtime_ns != info.st_mtime_ns
                or after.st_ctime_ns != info.st_ctime_ns
                or after.st_size != info.st_size or after.st_nlink != info.st_nlink
                or after.st_mode != info.st_mode or after.st_uid != info.st_uid):
            raise MaterializationError("Staged file content or metadata changed.")
        return data


def _read_inventory(fd: int, files: tuple[SourceFile, ...], device: int) -> tuple[SourceFile, ...]:
    expected = _expected_children(files)
    by_path = {file.path: file.data for file in files}
    result: list[SourceFile] = []

    def visit(parent: int, prefix: str) -> None:
        _check_names(parent, expected[prefix])
        for name in sorted(expected[prefix]):
            path = prefix + "/" + name if prefix else name
            if path in expected:
                with _directory(name, parent, device) as child:
                    visit(child, path)
            else:
                result.append(SourceFile(path, _read_file(parent, name, by_path[path], device)))
        _check_names(parent, expected[prefix])

    visit(fd, "")
    return tuple(result)


def verify_prepared(prepared: PreparedBundles, request: IsolatedTestRequest,
                    target: TargetBundle, suite: TestSuiteBundle) -> None:
    """Verify complete staged bytes and rehash against the trusted request."""
    _linux_required()
    if not matches_request(request, target, suite):
        raise MaterializationError("Bundle request mismatch.")
    try:
        with _directory(str(prepared.root)) as root:
            device = _check_directory(root)
            _check_names(root, {"target", "suite"})
            with _directory("target", root, device) as target_fd:
                observed_target = TargetBundle(_read_inventory(target_fd, target.files, device))
            with _directory("suite", root, device) as suite_fd:
                observed_suite = TestSuiteBundle(_read_inventory(suite_fd, suite.files, device),
                                                 suite.case_ids)
            _check_names(root, {"target", "suite"})
            if not matches_request(request, observed_target, observed_suite):
                raise MaterializationError("Staged bundle digest mismatch.")
    except (OSError, ValueError) as exc:
        raise MaterializationError("Staged bundle verification unavailable.") from exc


def _stage_bundle(root: int, name: str, files: tuple[SourceFile, ...], device: int) -> None:
    """Create one owner-private bundle tree and write its validated files."""
    os.mkdir(name, 0o700, dir_fd=root)
    with _directory(name, root, device) as child:
        for file in files:
            _write_path(child, file.path.split("/"), file.data, device)


@contextmanager
def prepare_bundles(request: IsolatedTestRequest, target: TargetBundle,
                    suite: TestSuiteBundle) -> Iterator[PreparedBundles]:
    """Stage only validated bytes, verify, yield; no target imports or execution."""
    _linux_required()
    if not matches_request(request, target, suite):
        raise MaterializationError("Bundle request mismatch.")
    with tempfile.TemporaryDirectory(prefix="codeaudit-bundles-", dir="/tmp") as directory:
        prepared = PreparedBundles(Path(directory))
        try:
            with _directory(directory) as root:
                device = _check_directory(root)
                for name, files in (("target", target.files), ("suite", suite.files)):
                    _stage_bundle(root, name, files, device)
            verify_prepared(prepared, request, target, suite)
        except OSError as exc:
            raise MaterializationError("Bundle preparation unavailable.") from exc
        yield prepared
