"""Assess recovery evidence consistency, without performing failover."""
from dataclasses import dataclass, field

from ..domain.trust_anchor import MAX_GENERATION
from ..domain.writer_epoch import RecoveryObservation, WriterEpoch, valid_digest


@dataclass(frozen=True)
class FailoverAssessment:
    evidence_matched: bool
    reason: str
    execution_authorized: bool = field(default=False, init=False)
    promotion_authorized: bool = field(default=False, init=False)
    admission_authorized: bool = field(default=False, init=False)


def _is_successor(previous: WriterEpoch, proposed: WriterEpoch) -> bool:
    return (
        previous.namespace == proposed.namespace
        and previous.epoch < MAX_GENERATION
        and proposed.epoch == previous.epoch + 1
        and proposed.timeline > previous.timeline
        and proposed.primary == previous.standby
        and proposed.standby != previous.primary
    )


def assess_failover_evidence(
    previous: WriterEpoch, proposed: WriterEpoch, *,
    checkpoint: str, controller: RecoveryObservation | None,
    witness: RecoveryObservation | None,
) -> FailoverAssessment:
    """Compare reports with independently trusted expected recovery metadata.

    Exact matching does not authenticate reports, prove continuity, establish
    physical independence or enforce fencing. The old primary cannot be
    reused as the replacement standby by this conservative policy. No
    promotion, admission, reservation or execution operation is performed.
    """
    if type(previous) is not WriterEpoch or type(proposed) is not WriterEpoch:
        return FailoverAssessment(False, "epoch-unverified")
    if not valid_digest(checkpoint) or not _is_successor(previous, proposed):
        return FailoverAssessment(False, "invalid-recovery-transition")
    if type(controller) is not RecoveryObservation or type(witness) is not RecoveryObservation:
        return FailoverAssessment(False, "recovery-evidence-unavailable")
    if controller != witness:
        return FailoverAssessment(False, "recovery-evidence-disagrees")
    if (controller.previous, controller.proposed, controller.checkpoint) != (
        previous, proposed, checkpoint,
    ):
        return FailoverAssessment(False, "recovery-evidence-unbound")
    if not all(controller.flags()):
        return FailoverAssessment(False, "recovery-controls-unconfirmed")
    return FailoverAssessment(True, "recovery-evidence-only")
