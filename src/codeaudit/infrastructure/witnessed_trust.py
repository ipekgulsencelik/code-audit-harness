"""Witnessed snapshot loading; not an atomic runtime admission decision."""
from pathlib import Path

from ..domain.trust_anchor import TrustAnchor
from ..domain.trusted_time import TrustedClock, TrustedTimeWindow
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


def load_temporally_witnessed_trust(
    path: Path, *, authority: TrustAnchorSource, witness: TrustAnchorSource,
    clock: TrustedClock,
) -> tuple[TrustAnchor, TrustSnapshot]:
    """Check anchor validity over independently observed time bounds.

    The trusted clock must account for source uncertainty and transport
    delay. This is still snapshot verification, not execution admission.
    """
    if authority is witness:
        raise ValueError("Distinct trust authority and witness required.")
    try:
        start = clock.read()
        if type(start) is not TrustedTimeWindow:
            raise ValueError("Trusted time unavailable.")
        anchor = _read_matching(authority, witness, now=start.earliest)
        if not start.within(not_before=anchor.not_before, expires_at=anchor.expires_at):
            raise ValueError("Uncertain anchor validity.")
        snapshot = load_current_trust_snapshot(
            path, anchor=anchor, generation_floor=anchor.generation, now=start.earliest,
        )
        if _read_matching(authority, witness, now=start.earliest) != anchor:
            raise ValueError("Trust changed during snapshot load.")
        finish = clock.read()
        if (type(finish) is not TrustedTimeWindow
                or finish.earliest < start.earliest or finish.latest < start.latest
                or not finish.within(
                    not_before=anchor.not_before, expires_at=anchor.expires_at,
                )):
            raise ValueError("Trust time invalid after snapshot load.")
        return anchor, snapshot
    except Exception as exc:
        raise ValueError("Temporal trust unavailable or inconsistent.") from exc


def load_temporally_witnessed_trust_snapshot(
    path: Path, *, authority: TrustAnchorSource, witness: TrustAnchorSource,
    clock: TrustedClock,
) -> TrustSnapshot:
    """Compatibility wrapper returning only the verified snapshot."""
    _, snapshot = load_temporally_witnessed_trust(
        path, authority=authority, witness=witness, clock=clock,
    )
    return snapshot
