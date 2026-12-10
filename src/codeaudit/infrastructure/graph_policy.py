"""Read a trusted architecture policy file; validation lives in the domain."""
import json
from pathlib import Path

from ..domain.module_graph import MAX_POLICY_BYTES, GraphPolicy, parse_policy


def load_policy(path: Path) -> GraphPolicy:
    with path.open("rb") as stream:
        raw = stream.read(MAX_POLICY_BYTES + 1)
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("Policy too large.")
    return parse_policy(json.loads(raw))
