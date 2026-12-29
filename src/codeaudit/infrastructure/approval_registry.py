"""Strict exact-byte approval registry loading from a protected trust anchor.

No file reads, network, trust-anchor discovery, or execution authorization.
The caller must supply both bytes and a digest independent of the candidate.
"""
import hashlib
import json
import re

from ..domain.approval_trust import ApprovalPin, ApprovalTrustStore, MAX_APPROVAL_PINS

MAX_REGISTRY_BYTES = 256 * 1024
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class ApprovalRegistryError(ValueError):
    """The pinned registry is missing, changed or malformed."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ApprovalRegistryError("Duplicate approval registry field.")
        result[key] = value
    return result


def _reject_number(value: str) -> None:
    raise ApprovalRegistryError("Invalid approval registry number.")


def _parse_pin(document: object) -> ApprovalPin:
    if type(document) is not dict or set(document) != {
            "digest", "not_before", "expires_at", "revoked"}:
        raise ApprovalRegistryError("Invalid approval registry entry fields.")
    return ApprovalPin(document["digest"], document["not_before"],
                       document["expires_at"], document["revoked"])


def _parse_registry(document: object) -> ApprovalTrustStore:
    if type(document) is not dict or set(document) != {"schema_version", "pins"}:
        raise ApprovalRegistryError("Invalid approval registry fields.")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ApprovalRegistryError("Unsupported approval registry schema.")
    pins = document["pins"]
    if type(pins) is not list or not 1 <= len(pins) <= MAX_APPROVAL_PINS:
        raise ApprovalRegistryError("Invalid approval registry entry count.")
    return ApprovalTrustStore(tuple(_parse_pin(pin) for pin in pins))


def load_pinned_registry(raw: bytes, *, trusted_digest: str) -> ApprovalTrustStore:
    """Verify exact bytes, then decode the v1 schema into validated immutable pins."""
    if type(trusted_digest) is not str or _DIGEST.fullmatch(trusted_digest) is None:
        raise ApprovalRegistryError("Independent registry digest required.")
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_REGISTRY_BYTES:
        raise ApprovalRegistryError("Invalid approval registry size or type.")
    if "sha256:" + hashlib.sha256(raw).hexdigest() != trusted_digest:
        raise ApprovalRegistryError("Approval registry digest mismatch.")
    try:
        document = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                              parse_float=_reject_number, parse_constant=_reject_number)
        return _parse_registry(document)
    except (ValueError, TypeError, RecursionError):
        raise ApprovalRegistryError("Invalid pinned approval registry.") from None
