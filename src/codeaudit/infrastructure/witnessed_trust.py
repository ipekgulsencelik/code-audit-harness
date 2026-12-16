"""Witnessed snapshot loading; not an atomic runtime admission decision."""
from pathlib import Path

from ..domain.trust_anchor import TrustAnchor
from ..domain.trust_witness import TrustAnchorSource
from .trust_snapshot import TrustSnapshot, load_current_trust_snapshot


def _read_matching(
    authority: TrustAnchorSource, witness: TrustAnchorSource, *, now: int,
) -> TrustAnchor:
    primary = authority.current()
    observed = witness.current()
    if (type(primary) is not TrustAnchor or type(observed) is not TrustAnchor
            or primary != observed
            or not primary.is_current(generation_floor=observed.generation, now=now)):
        raise ValueError("Independent trust anchors do not agree.")
    return primary


def load_witnessed_trust_snapshot(
    path: Path, *, authority: TrustAnchorSource, witness: TrustAnchorSource, now: int,
) -> TrustSnapshot:
    """Require matching full anchors before and after a bounded snapshot read.

    Neither caller-supplied time nor separate Python objects establish physical
    independence. Trusted deployment must supply both independent current
    sources and a trusted clock. Repeated observations detect some concurrent
    rotations but cannot prove atomicity or freshness at later execution.
    An unavailable or inconsistent witness never permits fallback.
    """
    if authority is witness:
        raise ValueError("Distinct trust authority and witness required.")
    try:
        anchor = _read_matching(authority, witness, now=now)
        snapshot = load_current_trust_snapshot(
            path, anchor=anchor, generation_floor=anchor.generation, now=now,
        )
        if _read_matching(authority, witness, now=now) != anchor:
            raise ValueError("Trust changed during snapshot load.")
        return snapshot
    except Exception as exc:
        raise ValueError("Witnessed trust unavailable or inconsistent.") from exc
