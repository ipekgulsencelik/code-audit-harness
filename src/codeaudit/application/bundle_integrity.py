"""Deterministic domain-separated hashes; no filesystem access or execution."""
import hashlib

from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.ports import SourceFile


def _framed(data: bytes) -> bytes:
    return len(data).to_bytes(8, "big") + data


def _digest(label: bytes, files: tuple[SourceFile, ...], cases: tuple[str, ...]) -> str:
    hasher = hashlib.sha256()
    hasher.update(b"codeaudit-bundle-v1\x00")
    hasher.update(_framed(label))
    hasher.update(len(files).to_bytes(8, "big"))
    for file in sorted(files, key=lambda item: item.path):
        hasher.update(_framed(file.path.encode("ascii")))
        hasher.update(_framed(file.data))
    hasher.update(len(cases).to_bytes(8, "big"))
    for case in sorted(cases):
        hasher.update(_framed(case.encode("ascii")))
    return "sha256:" + hasher.hexdigest()


def target_digest(bundle: TargetBundle) -> str:
    if type(bundle) is not TargetBundle:
        raise ValueError("Validated target bundle required.")
    return _digest(b"target", bundle.files, ())


def suite_digest(bundle: TestSuiteBundle) -> str:
    if type(bundle) is not TestSuiteBundle:
        raise ValueError("Validated test suite bundle required.")
    return _digest(b"suite", bundle.files, bundle.case_ids)


def matches_request(request: IsolatedTestRequest, target: TargetBundle,
                    suite: TestSuiteBundle) -> bool:
    """Integrity against an independently trusted request, not provenance."""
    if (type(request) is not IsolatedTestRequest or type(target) is not TargetBundle
            or type(suite) is not TestSuiteBundle):
        return False
    return (request.expected_cases == len(suite.case_ids)
            and request.snapshot_digest == target_digest(target)
            and request.suite_digest == suite_digest(suite))
