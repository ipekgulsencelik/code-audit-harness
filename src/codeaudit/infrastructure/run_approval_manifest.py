"""Strict bounded approval manifest verification against an external trust anchor.

The expected manifest digest MUST come from protected configuration independent
of the audited target, candidate request and manifest bytes. A matching hash
does not authenticate an approver or establish execution safety.
"""
import hashlib
import json
import re

from ..application.run_approval import ApprovalAssessment, assess_approved_request
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.sandbox import SandboxPolicy

MAX_MANIFEST_BYTES = 8192
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class ApprovalManifestError(ValueError):
    """Missing or malformed pinned approval evidence."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ApprovalManifestError("Duplicate manifest field.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ApprovalManifestError("Nonstandard JSON constant.")


def _parse_request(document: object) -> IsolatedTestRequest:
    if not isinstance(document, dict) or set(document) != {
            "schema_version", "snapshot_digest", "suite_digest", "expected_cases", "policy"}:
        raise ApprovalManifestError("Invalid approval manifest fields.")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ApprovalManifestError("Unsupported approval manifest version.")
    policy = document["policy"]
    if not isinstance(policy, dict) or set(policy) != {
            "image", "cpu_millis", "memory_mib", "pids", "timeout_seconds"}:
        raise ApprovalManifestError("Invalid approval policy fields.")
    return IsolatedTestRequest(
        SandboxPolicy(image=policy["image"], cpu_millis=policy["cpu_millis"],
                      memory_mib=policy["memory_mib"], pids=policy["pids"],
                      timeout_seconds=policy["timeout_seconds"]),
        document["snapshot_digest"], document["suite_digest"], document["expected_cases"],
    )


def load_pinned_approval(raw: bytes, *, trusted_digest: str) -> IsolatedTestRequest:
    """Verify exact bytes before parsing; no path, network or default approval."""
    if (type(trusted_digest) is not str or len(trusted_digest) != 71
            or _DIGEST.fullmatch(trusted_digest) is None):
        raise ApprovalManifestError("Independent approval digest required.")
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        raise ApprovalManifestError("Invalid approval manifest size or type.")
    if "sha256:" + hashlib.sha256(raw).hexdigest() != trusted_digest:
        raise ApprovalManifestError("Approval manifest digest mismatch.")
    try:
        document = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                              parse_constant=_reject_constant)
        return _parse_request(document)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ApprovalManifestError("Invalid pinned approval manifest.") from exc


def assess_pinned_approval(raw: bytes, *, trusted_digest: str,
                           candidate: IsolatedTestRequest, target: TargetBundle,
                           suite: TestSuiteBundle) -> ApprovalAssessment:
    """Fail closed; caller-supplied pins are not independent trust anchors."""
    try:
        approved = load_pinned_approval(raw, trusted_digest=trusted_digest)
    except ApprovalManifestError:
        return ApprovalAssessment(False, "approval-manifest-unverified")
    return assess_approved_request(approved, candidate, target, suite)
