"""Load a pinned trust snapshot from a separately protected deployment.

A trusted operator must supply the current digest independently of the
snapshot and the audited repository. No clock, signer or pin is accepted
from the candidate. This module does not establish freshness or authority.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from ..domain.approval_trust import ApprovalPin, ApprovalTrustStore
from ..domain.trusted_signer import TrustedSigner, TrustedSignerRegistry
from ..domain.trust_anchor import MAX_GENERATION, TrustAnchor

MAX_SNAPSHOT_BYTES = 512 * 1024
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_KEY = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class TrustSnapshot:
    signers: TrustedSignerRegistry
    approvals: ApprovalTrustStore
    digest: str
    generation: int


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate snapshot field.")
        result[key] = value
    return result


def _object(value: object, fields: set[str]) -> dict[str, object]:
    if type(value) is not dict or set(value) != fields:
        raise ValueError("Unexpected snapshot fields.")
    return value


def _entries(value: object) -> list[object]:
    if type(value) is not list or not 1 <= len(value) <= 1024:
        raise ValueError("Invalid snapshot registry size.")
    return value


def _string(value: object) -> str:
    if type(value) is not str:
        raise ValueError("Expected snapshot string.")
    return value


def _integer(value: object) -> int:
    if type(value) is not int:
        raise ValueError("Expected snapshot integer.")
    return value


def _boolean(value: object) -> bool:
    if type(value) is not bool:
        raise ValueError("Expected snapshot boolean.")
    return value


def _signer(value: object) -> TrustedSigner:
    record = _object(value, {"signer_id", "public_key_hex", "not_before",
                             "expires_at", "revoked"})
    key = _string(record["public_key_hex"])
    if _KEY.fullmatch(key) is None:
        raise ValueError("Invalid public key encoding.")
    return TrustedSigner(
        _string(record["signer_id"]), bytes.fromhex(key),
        _integer(record["not_before"]), _integer(record["expires_at"]),
        _boolean(record["revoked"]),
    )


def _pin(value: object) -> ApprovalPin:
    record = _object(value, {"digest", "not_before", "expires_at", "revoked"})
    return ApprovalPin(
        _string(record["digest"]), _integer(record["not_before"]),
        _integer(record["expires_at"]), _boolean(record["revoked"]),
    )


def parse_trust_snapshot(raw: bytes, *, expected_digest: str) -> TrustSnapshot:
    """Verify exact bytes before decoding; reject malformed input as a unit."""
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_SNAPSHOT_BYTES
            or type(expected_digest) is not str
            or _DIGEST.fullmatch(expected_digest) is None):
        raise ValueError("Invalid trust snapshot input.")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected_digest):
        raise ValueError("Trust snapshot digest mismatch.")
    try:
        record = _object(
            json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object),
            {"schema_version", "generation", "signers", "approvals"},
        )
        if _integer(record["schema_version"]) != 2:
            raise ValueError("Unsupported trust snapshot version.")
        generation = _integer(record["generation"])
        if not 1 <= generation <= MAX_GENERATION:
            raise ValueError("Invalid snapshot generation.")
        signers = TrustedSignerRegistry(tuple(_signer(v) for v in _entries(record["signers"])))
        approvals = ApprovalTrustStore(tuple(_pin(v) for v in _entries(record["approvals"])))
        return TrustSnapshot(signers, approvals, digest, generation)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Invalid trust snapshot.") from exc


def load_trust_snapshot(path: Path, *, expected_digest: str) -> TrustSnapshot:
    """Read bounded bytes from a private POSIX file; no implicit fallback.

    The caller must protect all ancestors and same-UID processes. Final
    component no-follow and descriptor checks are defense in depth, not
    a race-free hostile-host guarantee. A current external pin is mandatory.
    """
    if (os.name != "posix" or not isinstance(path, Path)
            or not path.is_absolute() or ".." in path.parts):
        raise ValueError("Expected trusted absolute POSIX path.")
    try:
        parent = path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) != 0o700):
            raise ValueError("Unprotected trust directory.")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}
                    or info.st_nlink != 1
                    or not 1 <= info.st_size <= MAX_SNAPSHOT_BYTES):
                raise ValueError("Unprotected trust snapshot.")
            raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
        return parse_trust_snapshot(raw, expected_digest=expected_digest)
    except OSError as exc:
        raise ValueError("Trust snapshot unavailable.") from exc


def load_current_trust_snapshot(
    path: Path, *, anchor: TrustAnchor, generation_floor: int, now: int,
) -> TrustSnapshot:
    """Require current independent trust metadata before loading a snapshot.

    The floor is the exact currently authorized generation, not an arbitrary
    minimum chosen by the caller. The control plane must prevent stale reads
    and concurrent rotation races. This loader does not implement that plane.
    """
    if type(anchor) is not TrustAnchor or not anchor.is_current(
        generation_floor=generation_floor, now=now,
    ):
        raise ValueError("Trust anchor is not current.")
    snapshot = load_trust_snapshot(path, expected_digest=anchor.digest)
    if snapshot.generation != anchor.generation:
        raise ValueError("Trust snapshot generation mismatch.")
    return snapshot
