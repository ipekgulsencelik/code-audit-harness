"""Read and optionally pin a trusted architecture policy's exact bytes."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from ..application.audit import valid_policy_pin
from ..domain.module_graph import MAX_POLICY_BYTES, GraphPolicy, parse_policy


class PolicyPinMismatch(ValueError):
    """The selected policy bytes do not match the caller's trusted pin."""


@dataclass(frozen=True)
class LoadedGraphPolicy:
    policy: GraphPolicy
    sha256: str


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate graph policy field.")
        fields[key] = value
    return fields


def load_policy_evidence(path: Path, expected_sha256: str | None = None) -> LoadedGraphPolicy:
    """Read once, check the optional pin, and parse the same in-memory bytes."""
    if expected_sha256 is not None and not valid_policy_pin(expected_sha256):
        raise ValueError("Invalid graph policy SHA-256 pin.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_POLICY_BYTES + 1)
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("Policy too large.")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise PolicyPinMismatch("Trusted graph policy SHA-256 mismatch.")
    try:
        decoded = json.loads(raw, object_pairs_hook=_unique_fields)
    except RecursionError as exc:
        raise ValueError("Graph policy is nested too deeply.") from exc
    return LoadedGraphPolicy(parse_policy(decoded), digest)


def load_policy(path: Path) -> GraphPolicy:
    """Load an unpinned policy; retain the existing policy-only API."""
    return load_policy_evidence(path).policy
