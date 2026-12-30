"""Check external hold read-back around independent signed fence evidence."""
from typing import Protocol

from ..domain.fence_evidence import FencePlan
from ..domain.fence_hold import FenceHoldReader, FenceHoldSnapshot
from .failover_evidence import FailoverAssessment


class FenceEvidenceVerifier(Protocol):
    """Trusted verifier port; deployment supplies the signed implementation."""

    def assess(self, expected: FencePlan) -> FailoverAssessment:
        ...


class FenceHoldMonitor:
    """Require stable external hold state before and after evidence checking.

    The protected caller supplies the current plan and authenticated reader
    and verifier. The reader's revision semantics must detect intervening
    release or changes even if controls later return to the original values.
    This is not an atomic check, a lease, or a physical fence operation.
    It cannot guarantee the hold remains active after the last read, and
    cannot bound a blocked callback. No authorization or retry is provided.
    """

    def __init__(self, reader: FenceHoldReader, verifier: FenceEvidenceVerifier) -> None:
        self._reader = reader
        self._verifier = verifier

    def _read(self, expected: FencePlan) -> FenceHoldSnapshot | None:
        snapshot = self._reader.read(expected)
        if (type(snapshot) is not FenceHoldSnapshot or snapshot.plan != expected
                or not all(snapshot.controls())):
            return None
        return snapshot

    def assess(self, expected: FencePlan) -> FailoverAssessment:
        if type(expected) is not FencePlan:
            return FailoverAssessment(False, "fence-plan-unverified")
        try:
            before = self._read(expected)
            if before is None:
                return FailoverAssessment(False, "fence-hold-unconfirmed")
            result = self._verifier.assess(expected)
            if (type(result) is not FailoverAssessment or result.evidence_matched is not True
                    or result.reason != "fence-evidence-only"):
                return FailoverAssessment(False, "fence-hold-evidence-unverified")
            after = self._read(expected)
            if after != before:
                return FailoverAssessment(False, "fence-hold-changed")
            return FailoverAssessment(True, "fence-hold-evidence-only")
        except Exception:
            return FailoverAssessment(False, "fence-hold-unavailable")
